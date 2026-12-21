package main

// Dynamic analysis (PMA ch.3) through a sandbox agent that runs on the
// analyst's own PC (VMware Workstation: Windows 10 VM + REMnux/INetSim).
//
// The VPS never reaches into the lab: the agent polls the API with a shared
// token (DYN_AGENT_TOKEN), claims a queued job, downloads the sample, runs it
// in the VM, parses the artefacts locally (sandbox/dynparse) and uploads a
// small zip of results. The API keeps them in data/results/<sha>/dynamic/.
//
// Running a sample is always an explicit user action (button in the UI).

import (
	"archive/zip"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const dynAgentKey = "dyn:agent" // Redis: last agent heartbeat (JSON, expires)

var (
	dynIDRe     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	dynExportRe = regexp.MustCompile(`^[A-Za-z0-9_@?$#.]{1,128}$`)
	dynShotRe   = regexp.MustCompile(`^shot_[A-Za-z0-9_-]{1,40}\.png$`)
	// Files the agent may upload (flat names, nothing else is extracted).
	dynResultFiles = map[string]bool{
		"report_dynamic.md": true, "IOCs_dynamic.json": true, "dynamic_summary.json": true,
		"suricata_dynamic.rules": true, "network.pcap": true, "controller.log": true,
		"guest.log": true, "run.json": true,
	}
)

type dynOptions struct {
	Duration   int    `json:"duration"`
	Args       string `json:"args"`
	DllExport  string `json:"dll_export"`
	Dump       bool   `json:"dump"`
	NoAutoruns bool   `json:"no_autoruns"`
}

type dynJob struct {
	ID         string     `json:"id"`
	SHA256     string     `json:"sha256"`
	Status     string     `json:"status"` // queued | running | done | error
	Options    dynOptions `json:"options"`
	Progress   *string    `json:"progress"`
	Error      *string    `json:"error"`
	Agent      *string    `json:"agent"`
	Score      *int       `json:"score"`
	Verdict    *string    `json:"verdict"`
	CreatedAt  int64      `json:"created_at"`
	ClaimedAt  *int64     `json:"claimed_at"`
	FinishedAt *int64     `json:"finished_at"`
}

const dynCols = `id, sha256, status, options, progress, error, agent, score, verdict, created_at, claimed_at, finished_at`

func scanDynJob(row interface{ Scan(...any) error }) (*dynJob, error) {
	j := &dynJob{}
	var opts string
	if err := row.Scan(&j.ID, &j.SHA256, &j.Status, &opts, &j.Progress, &j.Error, &j.Agent, &j.Score, &j.Verdict,
		&j.CreatedAt, &j.ClaimedAt, &j.FinishedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(opts), &j.Options)
	return j, nil
}

func (a *App) dynEnabled() bool { return len(a.cfg.DynAgentToken) >= 32 }

func (a *App) dynDir(sha string) string { return filepath.Join(a.resultsDir(sha), "dynamic") }

// reapDynamic fails jobs whose agent stopped reporting (PC off, crash...).
func (a *App) reapDynamic() {
	_, _ = a.db.Exec(`UPDATE dynamic_jobs SET status='error', finished_at=unixepoch(),
		error='agent không phản hồi (máy sandbox tắt hoặc lỗi giữa chừng)'
		WHERE status='running' AND claimed_at < unixepoch() - 3600 - coalesce(json_extract(options,'$.duration'),120)`)
}

// ── User endpoints ───────────────────────────────────────────

type dynAgentInfo struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	LastSeen int64  `json:"last_seen"`
}

func (a *App) dynAgent(r *http.Request) *dynAgentInfo {
	s, err := a.rdb.Get(r.Context(), dynAgentKey).Result()
	if err != nil {
		return nil
	}
	var info dynAgentInfo
	if json.Unmarshal([]byte(s), &info) != nil {
		return nil
	}
	return &info
}

func (a *App) handleDynStatus(w http.ResponseWriter, r *http.Request) {
	a.reapDynamic()
	var queued, running int
	_ = a.db.QueryRow(`SELECT count(*) FILTER (WHERE status='queued'), count(*) FILTER (WHERE status='running') FROM dynamic_jobs`).
		Scan(&queued, &running)
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled": a.dynEnabled(), "agent": a.dynAgent(r), "queued": queued, "running": running,
	})
}

func (a *App) handleDynCreate(w http.ResponseWriter, r *http.Request) {
	sha, ok := a.shaParam(w, r)
	if !ok {
		return
	}
	if !a.dynEnabled() {
		httpError(w, http.StatusServiceUnavailable, "phân tích động chưa bật (đặt DYN_AGENT_TOKEN trong .env)")
		return
	}
	var opts dynOptions
	if err := readJSON(r, &opts); err != nil {
		httpError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if opts.Duration == 0 {
		opts.Duration = 120
	}
	if opts.Duration < 30 || opts.Duration > 900 {
		httpError(w, http.StatusBadRequest, "thời gian chạy phải từ 30 đến 900 giây")
		return
	}
	opts.Args = strings.TrimSpace(opts.Args)
	if len(opts.Args) > 512 || strings.ContainsAny(opts.Args, "\r\n\x00") {
		httpError(w, http.StatusBadRequest, "tham số không hợp lệ (tối đa 512 ký tự, một dòng)")
		return
	}
	opts.DllExport = strings.TrimSpace(opts.DllExport)
	if opts.DllExport != "" && !dynExportRe.MatchString(opts.DllExport) {
		httpError(w, http.StatusBadRequest, "tên export không hợp lệ")
		return
	}
	var kind string
	if err := a.db.QueryRow(`SELECT kind FROM samples WHERE sha256=?`, sha).Scan(&kind); err != nil {
		httpError(w, http.StatusNotFound, "not found")
		return
	}
	if kind != kindFile {
		httpError(w, http.StatusBadRequest, "chỉ chạy động được mẫu loại file")
		return
	}
	if _, err := os.Stat(a.samplePath(sha)); err != nil {
		httpError(w, http.StatusGone, "sample file missing")
		return
	}
	var active int
	_ = a.db.QueryRow(`SELECT count(*) FROM dynamic_jobs WHERE sha256=? AND status IN ('queued','running')`, sha).Scan(&active)
	if active > 0 {
		httpError(w, http.StatusConflict, "mẫu này đang có một lần chạy động chưa xong")
		return
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	id := hex.EncodeToString(b)
	ob, _ := json.Marshal(opts)
	u := userFrom(r)
	if _, err := a.db.Exec(`INSERT INTO dynamic_jobs(id, sha256, status, options, progress, created_by, created_at)
		VALUES(?,?,'queued',?,'đang chờ agent nhận job',?,unixepoch())`, id, sha, string(ob), u.ID); err != nil {
		httpError(w, http.StatusInternalServerError, "db error")
		return
	}
	a.audit(r, u.ID, "dynamic_run", fmt.Sprintf("%s %s %ds", sha, id, opts.Duration))
	j, _ := scanDynJob(a.db.QueryRow(`SELECT `+dynCols+` FROM dynamic_jobs WHERE id=?`, id))
	writeJSON(w, http.StatusAccepted, j)
}

func (a *App) handleDynGet(w http.ResponseWriter, r *http.Request) {
	sha, ok := a.shaParam(w, r)
	if !ok {
		return
	}
	a.reapDynamic()
	rows, err := a.db.Query(`SELECT `+dynCols+` FROM dynamic_jobs WHERE sha256=? ORDER BY created_at DESC LIMIT 20`, sha)
	if err != nil {
		httpError(w, http.StatusInternalServerError, "db error")
		return
	}
	defer rows.Close()
	jobs := []*dynJob{}
	for rows.Next() {
		if j, err := scanDynJob(rows); err == nil {
			jobs = append(jobs, j)
		}
	}
	type fileInfo struct {
		Name string `json:"name"`
		Size int64  `json:"size"`
	}
	files := []fileInfo{}
	if ents, err := os.ReadDir(a.dynDir(sha)); err == nil {
		for _, e := range ents {
			if info, err := e.Info(); err == nil && info.Mode().IsRegular() {
				files = append(files, fileInfo{e.Name(), info.Size()})
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": a.dynEnabled(), "agent": a.dynAgent(r), "jobs": jobs, "files": files})
}

func (a *App) handleDynFile(w http.ResponseWriter, r *http.Request) {
	sha, ok := a.shaParam(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	if !dynResultFiles[name] && !dynShotRe.MatchString(name) {
		httpError(w, http.StatusBadRequest, "invalid name")
		return
	}
	ctype, attach := "text/plain; charset=utf-8", r.URL.Query().Get("download") == "1"
	switch filepath.Ext(name) {
	case ".md":
		ctype = "text/markdown; charset=utf-8"
	case ".json":
		ctype = "application/json; charset=utf-8"
	case ".png":
		ctype = "image/png"
	case ".pcap":
		ctype, attach = "application/vnd.tcpdump.pcap", true
	}
	serveResult(w, r, filepath.Join(a.dynDir(sha), name), ctype, attach)
}

func (a *App) handleDynCancel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !dynIDRe.MatchString(id) {
		httpError(w, http.StatusBadRequest, "invalid id")
		return
	}
	res, _ := a.db.Exec(`UPDATE dynamic_jobs SET status='error', error='đã huỷ', finished_at=unixepoch()
		WHERE id=? AND status IN ('queued','running')`, id)
	if n, _ := res.RowsAffected(); n == 0 {
		httpError(w, http.StatusConflict, "job không còn chạy")
		return
	}
	a.audit(r, userFrom(r).ID, "dynamic_cancel", id)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ── Agent endpoints (Bearer DYN_AGENT_TOKEN) ─────────────────

func (a *App) requireAgent(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !a.dynEnabled() {
			httpError(w, http.StatusServiceUnavailable, "dynamic analysis disabled")
			return
		}
		ip := clientIP(r)
		tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(tok), []byte(a.cfg.DynAgentToken)) != 1 {
			if !a.limiter.Allow("agent-fail:"+ip, 10, 10) {
				httpError(w, http.StatusTooManyRequests, "too many attempts")
				return
			}
			httpError(w, http.StatusUnauthorized, "bad agent token")
			return
		}
		next(w, r)
	})
}

func (a *App) agentHeartbeat(r *http.Request, name, version string) {
	if name == "" {
		name = "sandbox"
	}
	b, _ := json.Marshal(dynAgentInfo{Name: trunc(name, 64), Version: trunc(version, 32), LastSeen: time.Now().Unix()})
	_ = a.rdb.Set(r.Context(), dynAgentKey, b, 3*time.Minute).Err()
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (a *App) handleAgentClaim(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Agent   string `json:"agent"`
		Version string `json:"version"`
	}
	_ = readJSON(r, &req)
	a.agentHeartbeat(r, req.Agent, req.Version)
	a.reapDynamic()
	for i := 0; i < 5; i++ {
		var id, sha, opts string
		err := a.db.QueryRow(`UPDATE dynamic_jobs SET status='running', claimed_at=unixepoch(), agent=?, progress='agent đã nhận job'
			WHERE id=(SELECT id FROM dynamic_jobs WHERE status='queued' ORDER BY created_at LIMIT 1) AND status='queued'
			RETURNING id, sha256, options`, trunc(req.Agent, 64)).Scan(&id, &sha, &opts)
		if errors.Is(err, sql.ErrNoRows) {
			writeJSON(w, http.StatusOK, map[string]any{"job": nil})
			return
		}
		if err != nil {
			httpError(w, http.StatusInternalServerError, "db error")
			return
		}
		var name, md5s string
		var size int64
		var md5n sql.NullString
		if a.db.QueryRow(`SELECT filename, size, md5 FROM samples WHERE sha256=?`, sha).Scan(&name, &size, &md5n) != nil {
			_, _ = a.db.Exec(`UPDATE dynamic_jobs SET status='error', error='mẫu đã bị xoá', finished_at=unixepoch() WHERE id=?`, id)
			continue
		}
		md5s = md5n.String
		if _, err := os.Stat(a.samplePath(sha)); err != nil {
			_, _ = a.db.Exec(`UPDATE dynamic_jobs SET status='error', error='sample file missing', finished_at=unixepoch() WHERE id=?`, id)
			continue
		}
		var o dynOptions
		_ = json.Unmarshal([]byte(opts), &o)
		a.log.Info("dynamic job claimed", "id", id, "sha256", sha, "agent", req.Agent)
		writeJSON(w, http.StatusOK, map[string]any{"job": map[string]any{
			"id": id, "sha256": sha, "md5": md5s, "filename": name, "size": size, "options": o,
		}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": nil})
}

// agentJob loads a job the agent is working on; only running jobs accept updates
// (a job cancelled from the UI makes the agent stop at its next call).
func (a *App) agentJob(w http.ResponseWriter, r *http.Request) (*dynJob, bool) {
	id := r.PathValue("id")
	if !dynIDRe.MatchString(id) {
		httpError(w, http.StatusBadRequest, "invalid id")
		return nil, false
	}
	j, err := scanDynJob(a.db.QueryRow(`SELECT `+dynCols+` FROM dynamic_jobs WHERE id=?`, id))
	if err != nil {
		httpError(w, http.StatusNotFound, "not found")
		return nil, false
	}
	if j.Status != "running" {
		httpError(w, http.StatusConflict, "job is "+j.Status)
		return nil, false
	}
	return j, true
}

func (a *App) handleAgentProgress(w http.ResponseWriter, r *http.Request) {
	j, ok := a.agentJob(w, r)
	if !ok {
		return
	}
	var req struct {
		Message string `json:"message"`
		Agent   string `json:"agent"`
	}
	if readJSON(r, &req) != nil {
		httpError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	a.agentHeartbeat(r, req.Agent, "")
	_, _ = a.db.Exec(`UPDATE dynamic_jobs SET progress=? WHERE id=?`, trunc(req.Message, 300), j.ID)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleAgentSample(w http.ResponseWriter, r *http.Request) {
	j, ok := a.agentJob(w, r)
	if !ok {
		return
	}
	serveResult(w, r, a.samplePath(j.SHA256), "application/octet-stream", true)
}

func (a *App) handleAgentFail(w http.ResponseWriter, r *http.Request) {
	j, ok := a.agentJob(w, r)
	if !ok {
		return
	}
	var req struct {
		Error string `json:"error"`
	}
	_ = readJSON(r, &req)
	if req.Error == "" {
		req.Error = "agent reported a failure"
	}
	_, _ = a.db.Exec(`UPDATE dynamic_jobs SET status='error', error=?, finished_at=unixepoch() WHERE id=?`, trunc(req.Error, 1000), j.ID)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleAgentResult receives the result zip, extracts only the known flat
// file names into a fresh folder and swaps it in for the previous run.
func (a *App) handleAgentResult(w http.ResponseWriter, r *http.Request) {
	j, ok := a.agentJob(w, r)
	if !ok {
		return
	}
	max := a.cfg.DynMaxResultBytes
	r.Body = http.MaxBytesReader(w, r.Body, max)
	tmp, err := os.CreateTemp(filepath.Join(a.cfg.DataDir, "tmp"), "dyn-*.zip")
	if err != nil {
		httpError(w, http.StatusInternalServerError, "storage error")
		return
	}
	defer os.Remove(tmp.Name())
	n, err := io.Copy(tmp, r.Body)
	tmp.Close()
	if err != nil || n == 0 {
		httpError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("result zip missing or larger than %d MB", max>>20))
		return
	}
	zr, err := zip.OpenReader(tmp.Name())
	if err != nil {
		httpError(w, http.StatusBadRequest, "not a zip file")
		return
	}
	defer zr.Close()

	if err := os.MkdirAll(a.resultsDir(j.SHA256), 0o750); err != nil {
		httpError(w, http.StatusInternalServerError, "storage error")
		return
	}
	stage := filepath.Join(a.resultsDir(j.SHA256), ".dynamic-"+j.ID)
	_ = os.RemoveAll(stage)
	if err := os.Mkdir(stage, 0o750); err != nil {
		httpError(w, http.StatusInternalServerError, "storage error")
		return
	}
	budget := max * 4 // decompressed limit
	shots := 0
	for _, f := range zr.File {
		name := f.Name
		if !dynResultFiles[name] && !dynShotRe.MatchString(name) {
			continue // ignore anything unexpected (paths, dropped binaries, ...)
		}
		if dynShotRe.MatchString(name) {
			if shots++; shots > 20 {
				continue
			}
		}
		if int64(f.UncompressedSize64) > budget {
			_ = os.RemoveAll(stage)
			httpError(w, http.StatusRequestEntityTooLarge, "result too large once unpacked")
			return
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		out, err := os.OpenFile(filepath.Join(stage, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
		if err != nil {
			rc.Close()
			continue
		}
		written, err := io.Copy(out, io.LimitReader(rc, budget+1))
		rc.Close()
		out.Close()
		budget -= written
		if err != nil || budget < 0 {
			_ = os.RemoveAll(stage)
			httpError(w, http.StatusRequestEntityTooLarge, "result too large once unpacked")
			return
		}
	}

	var summary struct {
		Score   *int   `json:"dynamic_score"`
		Verdict string `json:"verdict"`
	}
	if b, err := os.ReadFile(filepath.Join(stage, "IOCs_dynamic.json")); err == nil {
		_ = json.Unmarshal(b, &summary)
	} else {
		_ = os.RemoveAll(stage)
		httpError(w, http.StatusBadRequest, "zip has no IOCs_dynamic.json")
		return
	}
	dst := a.dynDir(j.SHA256)
	_ = os.RemoveAll(dst)
	if err := os.Rename(stage, dst); err != nil {
		_ = os.RemoveAll(stage)
		httpError(w, http.StatusInternalServerError, "storage error")
		return
	}
	_, _ = a.db.Exec(`UPDATE dynamic_jobs SET status='done', progress='xong', score=?, verdict=?, finished_at=unixepoch() WHERE id=?`,
		summary.Score, trunc(summary.Verdict, 200), j.ID)
	a.log.Info("dynamic result stored", "id", j.ID, "sha256", j.SHA256, "bytes", n)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
