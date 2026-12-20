package main

// Domain / IP threat assessment jobs. The API parses and normalises the list
// the analyst pasted (one or many IPs / domains / URLs, defanged or not),
// stores the job in SQLite and queues it for the intel worker (intel_main.py),
// which writes data/intel/<id>/result.json (partial while running) and
// report.xlsx (Excel template of the domain-threat-assessment checklist).

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	intelQueueKey   = "intel:queue"
	intelEventsKey  = "intel:events"
	intelSourcesKey = "intel:sources"
)

var (
	intelIDRe    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	intelSplitRe = regexp.MustCompile(`[\s,;|]+`)
	domainRe     = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$`)
	// Defanged IOCs: evil[.]com, 1.2.3[.]4, hxxps[://]evil(.)com/x
	refang = strings.NewReplacer(
		"[.]", ".", "(.)", ".", "{.}", ".", "[dot]", ".", "(dot)", ".", "{dot}", ".",
		"[:]", ":", "[://]", "://", "[/]", "/", "[at]", "@",
	)
	schemeRe = regexp.MustCompile(`(?i)^h[xt]{2}p(s?):`)
)

type intelTarget struct {
	Value string `json:"value"`
	Kind  string `json:"kind"` // domain | ip
	Input string `json:"input,omitempty"`
}

type intelJob struct {
	ID         string         `json:"id"`
	Title      string         `json:"title"`
	Count      int            `json:"count"`
	Status     string         `json:"status"`
	Error      *string        `json:"error"`
	Summary    map[string]int `json:"summary"`
	VT         bool           `json:"vt"`
	Probe      bool           `json:"probe"`
	CreatedAt  int64          `json:"created_at"`
	StartedAt  *int64         `json:"started_at"`
	FinishedAt *int64         `json:"finished_at"`
}

const intelCols = `id, title, count, status, error, summary, vt, probe, created_at, started_at, finished_at`

func scanIntelJob(row interface{ Scan(...any) error }) (*intelJob, error) {
	var j intelJob
	var errS, sum sql.NullString
	var started, finished sql.NullInt64
	if err := row.Scan(&j.ID, &j.Title, &j.Count, &j.Status, &errS, &sum, &j.VT, &j.Probe, &j.CreatedAt,
		&started, &finished); err != nil {
		return nil, err
	}
	if errS.Valid {
		j.Error = &errS.String
	}
	if sum.Valid {
		_ = json.Unmarshal([]byte(sum.String), &j.Summary)
	}
	if started.Valid {
		j.StartedAt = &started.Int64
	}
	if finished.Valid {
		j.FinishedAt = &finished.Int64
	}
	return &j, nil
}

func (a *App) intelDir(id string) string { return filepath.Join(a.cfg.DataDir, "intel", id) }

// normalizeTarget turns one pasted token into a domain or IP. URLs keep their
// original text in Input (shown in the report) and are assessed by host.
func normalizeTarget(raw string) (intelTarget, bool) {
	orig := strings.Trim(strings.TrimSpace(raw), `"'<>(){}`)
	if strings.HasPrefix(orig, "[") && strings.HasSuffix(orig, "]") && !strings.Contains(orig[1:len(orig)-1], "]") {
		orig = orig[1 : len(orig)-1] // [evil.com] or [2001:db8::1]
	}
	s := strings.TrimSpace(refang.Replace(orig))
	s = schemeRe.ReplaceAllString(s, "http$1:")
	if s == "" {
		return intelTarget{}, false
	}
	host := s
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return intelTarget{}, false
		}
		host = u.Hostname()
	} else {
		if i := strings.IndexAny(host, "/?#"); i >= 0 {
			host = host[:i]
		}
		if i := strings.LastIndex(host, "@"); i >= 0 { // user@host
			host = host[i+1:]
		}
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.Trim(host, "[]")
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if ip := net.ParseIP(host); ip != nil {
		t := intelTarget{Value: ip.String(), Kind: "ip"}
		if orig != t.Value {
			t.Input = orig
		}
		return t, true
	}
	if len(host) > 253 || !domainRe.MatchString(host) {
		return intelTarget{}, false
	}
	t := intelTarget{Value: host, Kind: "domain"}
	if orig != host {
		t.Input = orig
	}
	return t, true
}

func parseTargets(text string, max int) (targets []intelTarget, rejected []string, truncated bool) {
	seen := map[string]bool{}
	for _, tok := range intelSplitRe.Split(text, -1) {
		if tok == "" {
			continue
		}
		t, ok := normalizeTarget(tok)
		if !ok {
			if len(rejected) < 50 {
				rejected = append(rejected, tok)
			}
			continue
		}
		if seen[t.Value] {
			continue
		}
		if len(targets) >= max {
			truncated = true
			break
		}
		seen[t.Value] = true
		targets = append(targets, t)
	}
	return
}

func (a *App) handleIntelCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Targets string `json:"targets"`
		VT      *bool  `json:"vt"`
		Probe   *bool  `json:"probe"`
	}
	if err := readJSON(r, &req); err != nil {
		httpError(w, http.StatusBadRequest, "bad request")
		return
	}
	targets, rejected, truncated := parseTargets(req.Targets, a.cfg.IntelMaxTargets)
	if len(targets) == 0 {
		msg := "không có domain/IP hợp lệ"
		if len(rejected) > 0 {
			msg += " (không đọc được: " + strings.Join(rejected[:min(len(rejected), 10)], ", ") + ")"
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": msg, "rejected": rejected})
		return
	}
	if truncated {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": "quá nhiều mục: tối đa " + strconv.Itoa(a.cfg.IntelMaxTargets) + " domain/IP mỗi lần"})
		return
	}
	vt := req.VT == nil || *req.VT
	probe := req.Probe == nil || *req.Probe
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	id := hex.EncodeToString(b)
	title := targets[0].Value
	if len(targets) > 1 {
		title += " +" + strconv.Itoa(len(targets)-1)
	}
	tj, _ := json.Marshal(targets)
	if _, err := a.db.Exec(`INSERT INTO intel_jobs(id, title, targets, count, status, vt, probe, created_by, created_at)
		VALUES(?,?,?,?, 'queued', ?,?,?, unixepoch())`, id, title, string(tj), len(targets), vt, probe, userFrom(r).ID); err != nil {
		httpError(w, http.StatusInternalServerError, "db error")
		return
	}
	if err := a.enqueueIntel(r.Context(), id, targets, vt, probe); err != nil {
		_, _ = a.db.Exec(`UPDATE intel_jobs SET status='error', error='queue unavailable' WHERE id=?`, id)
		httpError(w, http.StatusServiceUnavailable, "queue unavailable")
		return
	}
	a.audit(r, userFrom(r).ID, "intel", title)
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "count": len(targets), "targets": targets, "rejected": rejected})
}

func (a *App) enqueueIntel(ctx context.Context, id string, targets []intelTarget, vt, probe bool) error {
	b, _ := json.Marshal(map[string]any{"id": id, "targets": targets, "vt": vt, "probe": probe})
	return a.rdb.LPush(ctx, intelQueueKey, b).Err()
}

func (a *App) handleIntelList(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.Query(`SELECT ` + intelCols + ` FROM intel_jobs ORDER BY created_at DESC LIMIT 200`)
	if err != nil {
		httpError(w, http.StatusInternalServerError, "db error")
		return
	}
	defer rows.Close()
	out := []*intelJob{}
	for rows.Next() {
		j, err := scanIntelJob(rows)
		if err != nil {
			httpError(w, http.StatusInternalServerError, "db error")
			return
		}
		out = append(out, j)
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": out})
}

func (a *App) intelParam(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("id")
	if !intelIDRe.MatchString(id) {
		httpError(w, http.StatusBadRequest, "invalid id")
		return "", false
	}
	return id, true
}

// handleIntelGet returns the job row, its targets and the worker's result.json
// (partial while running, null before the worker starts).
func (a *App) handleIntelGet(w http.ResponseWriter, r *http.Request) {
	id, ok := a.intelParam(w, r)
	if !ok {
		return
	}
	j, err := scanIntelJob(a.db.QueryRow(`SELECT `+intelCols+` FROM intel_jobs WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		httpError(w, http.StatusNotFound, "not found")
		return
	} else if err != nil {
		httpError(w, http.StatusInternalServerError, "db error")
		return
	}
	var targetsJSON string
	_ = a.db.QueryRow(`SELECT targets FROM intel_jobs WHERE id=?`, id).Scan(&targetsJSON)
	var result json.RawMessage
	if b, err := os.ReadFile(filepath.Join(a.intelDir(id), "result.json")); err == nil && json.Valid(b) {
		result = b
	}
	_, xerr := os.Stat(filepath.Join(a.intelDir(id), "report.xlsx"))
	writeJSON(w, http.StatusOK, map[string]any{
		"job": j, "targets": json.RawMessage(targetsJSON), "result": result, "has_xlsx": xerr == nil,
	})
}

func (a *App) handleIntelFile(w http.ResponseWriter, r *http.Request) {
	id, ok := a.intelParam(w, r)
	if !ok {
		return
	}
	var name, ctype string
	switch r.PathValue("file") {
	case "report.xlsx":
		name, ctype = "report.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
	case "result.json":
		name, ctype = "result.json", "application/json; charset=utf-8"
	default:
		httpError(w, http.StatusNotFound, "not found")
		return
	}
	f, err := os.Open(filepath.Join(a.intelDir(id), name))
	if err != nil {
		httpError(w, http.StatusNotFound, "not found")
		return
	}
	defer f.Close()
	st, _ := f.Stat()
	ts := time.Unix(st.ModTime().Unix(), 0).Format("20060102-1504")
	ext := filepath.Ext(name)
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="domain-ip-assessment-`+ts+ext+`"`)
	http.ServeContent(w, r, "", st.ModTime(), f)
}

func (a *App) handleIntelDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := a.intelParam(w, r)
	if !ok {
		return
	}
	res, _ := a.db.Exec(`DELETE FROM intel_jobs WHERE id=?`, id)
	if n, _ := res.RowsAffected(); n == 0 {
		httpError(w, http.StatusNotFound, "not found")
		return
	}
	_ = os.RemoveAll(a.intelDir(id))
	a.audit(r, userFrom(r).ID, "intel-delete", id)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleIntelSources reports which intel sources the worker has keys for
// (published by the worker every minute; empty when it is not running).
func (a *App) handleIntelSources(w http.ResponseWriter, r *http.Request) {
	s, err := a.rdb.Get(r.Context(), intelSourcesKey).Result()
	if err != nil || !json.Valid([]byte(s)) {
		writeJSON(w, http.StatusOK, map[string]any{"online": false, "max_targets": a.cfg.IntelMaxTargets})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"online": true, "max_targets": a.cfg.IntelMaxTargets, "sources": json.RawMessage(s),
	})
}

// consumeIntelEvents applies intel worker status changes to SQLite.
func (a *App) consumeIntelEvents(ctx context.Context) {
	for ctx.Err() == nil {
		res, err := a.rdb.BRPop(ctx, 5*time.Second, intelEventsKey).Result()
		if errors.Is(err, redis.Nil) {
			continue
		}
		if err != nil {
			if ctx.Err() == nil {
				time.Sleep(time.Second)
			}
			continue
		}
		var ev struct {
			ID      string         `json:"id"`
			Status  string         `json:"status"`
			Error   string         `json:"error"`
			Summary map[string]int `json:"summary"`
		}
		if json.Unmarshal([]byte(res[1]), &ev) != nil || !intelIDRe.MatchString(ev.ID) {
			continue
		}
		switch ev.Status {
		case "running":
			_, _ = a.db.Exec(`UPDATE intel_jobs SET status='running', started_at=unixepoch() WHERE id=?`, ev.ID)
		case "done":
			sum, _ := json.Marshal(ev.Summary)
			_, _ = a.db.Exec(`UPDATE intel_jobs SET status='done', summary=?, finished_at=unixepoch() WHERE id=?`, string(sum), ev.ID)
		case "error":
			_, _ = a.db.Exec(`UPDATE intel_jobs SET status='error', error=?, finished_at=unixepoch() WHERE id=?`, ev.Error, ev.ID)
		}
	}
}

// requeueIntel re-submits intel jobs left queued/running by a restart.
func (a *App) requeueIntel(ctx context.Context) {
	for i := 0; i < 30; i++ {
		if a.rdb.Ping(ctx).Err() == nil {
			break
		}
		time.Sleep(time.Second)
	}
	if n, _ := a.rdb.LLen(ctx, intelQueueKey).Result(); n > 0 {
		return
	}
	rows, err := a.db.Query(`SELECT id, targets, vt, probe FROM intel_jobs WHERE status IN ('queued','running')`)
	if err != nil {
		return
	}
	type pending struct {
		id, targets string
		vt, probe   bool
	}
	var list []pending
	for rows.Next() {
		var p pending
		if rows.Scan(&p.id, &p.targets, &p.vt, &p.probe) == nil {
			list = append(list, p)
		}
	}
	rows.Close()
	for _, p := range list {
		var t []intelTarget
		if json.Unmarshal([]byte(p.targets), &t) != nil {
			continue
		}
		_, _ = a.db.Exec(`UPDATE intel_jobs SET status='queued', started_at=NULL WHERE id=?`, p.id)
		_ = a.enqueueIntel(ctx, p.id, t, p.vt, p.probe)
	}
}
