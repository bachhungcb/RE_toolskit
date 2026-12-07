package main

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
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
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var shaRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

type Sample struct {
	SHA256     string  `json:"sha256"`
	Filename   string  `json:"filename"`
	Size       int64   `json:"size"`
	MD5        *string `json:"md5"`
	SHA1       *string `json:"sha1"`
	FileType   *string `json:"file_type"`
	Score      *int    `json:"score"`
	Verdict    *string `json:"verdict"`
	Status     string  `json:"status"`
	Error      *string `json:"error"`
	CreatedAt  int64   `json:"created_at"`
	StartedAt  *int64  `json:"started_at"`
	FinishedAt *int64  `json:"finished_at"`
}

const sampleCols = `sha256, filename, size, md5, sha1, file_type, score, verdict, status, error, created_at, started_at, finished_at`

func scanSample(row interface{ Scan(...any) error }) (*Sample, error) {
	s := &Sample{}
	err := row.Scan(&s.SHA256, &s.Filename, &s.Size, &s.MD5, &s.SHA1, &s.FileType, &s.Score, &s.Verdict,
		&s.Status, &s.Error, &s.CreatedAt, &s.StartedAt, &s.FinishedAt)
	return s, err
}

func (a *App) shaParam(w http.ResponseWriter, r *http.Request) (string, bool) {
	sha := strings.ToLower(r.PathValue("sha"))
	if !shaRe.MatchString(sha) {
		httpError(w, http.StatusBadRequest, "invalid sha256")
		return "", false
	}
	return sha, true
}

func (a *App) resultsDir(sha string) string { return filepath.Join(a.cfg.DataDir, "results", sha) }
func (a *App) samplePath(sha string) string { return filepath.Join(a.cfg.DataDir, "samples", sha) }

// sanitizeName keeps a display-safe original filename (no paths, no control chars).
func sanitizeName(name string) string {
	name = filepath.Base(strings.ReplaceAll(name, "\\", "/"))
	var b strings.Builder
	for _, c := range name {
		if c < 0x20 || c == 0x7f || c == utf8.RuneError {
			continue
		}
		b.WriteRune(c)
	}
	out := b.String()
	if len(out) > 200 {
		out = out[:200]
	}
	if out == "" || out == "." || out == "/" {
		out = "sample.bin"
	}
	return out
}

// handleUpload streams the multipart file to disk while hashing (no full
// buffering in RAM), dedups by SHA-256 and enqueues a triage job.
func (a *App) handleUpload(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	if !a.limiter.Allow(fmt.Sprintf("upload:%d", u.ID), 30, 30) {
		httpError(w, http.StatusTooManyRequests, "upload rate exceeded")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, a.cfg.MaxUploadBytes+1<<20)
	mr, err := r.MultipartReader()
	if err != nil {
		httpError(w, http.StatusBadRequest, "expected multipart/form-data")
		return
	}
	force := r.URL.Query().Get("force") == "1"
	// VirusTotal is on for every job when configured, unless the request opts out with vt=0.
	useVT := a.cfg.VTEnabled && r.URL.Query().Get("vt") != "0"

	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			httpError(w, http.StatusBadRequest, "upload failed: "+err.Error())
			return
		}
		if part.FormName() != "file" || part.FileName() == "" {
			part.Close()
			continue
		}
		name := sanitizeName(part.FileName())

		tmp, err := os.CreateTemp(filepath.Join(a.cfg.DataDir, "tmp"), "up-*")
		if err != nil {
			httpError(w, http.StatusInternalServerError, "storage error")
			return
		}
		hs, h1, h5 := sha256.New(), sha1.New(), md5.New()
		n, err := io.Copy(io.MultiWriter(tmp, hs, h1, h5), io.LimitReader(part, a.cfg.MaxUploadBytes+1))
		tmp.Close()
		part.Close()
		if err != nil || n == 0 || n > a.cfg.MaxUploadBytes {
			os.Remove(tmp.Name())
			if n > a.cfg.MaxUploadBytes {
				httpError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("file exceeds %d MB", a.cfg.MaxUploadBytes>>20))
			} else {
				httpError(w, http.StatusBadRequest, "empty or broken upload")
			}
			return
		}
		sha := hex.EncodeToString(hs.Sum(nil))
		md5s, sha1s := hex.EncodeToString(h5.Sum(nil)), hex.EncodeToString(h1.Sum(nil))

		// Samples are stored by hash, read-only, never executable.
		dst := a.samplePath(sha)
		if _, err := os.Stat(dst); err == nil {
			os.Remove(tmp.Name())
		} else {
			_ = os.Chmod(tmp.Name(), 0o440)
			if err := os.Rename(tmp.Name(), dst); err != nil {
				os.Remove(tmp.Name())
				httpError(w, http.StatusInternalServerError, "storage error")
				return
			}
		}

		existing, err := scanSample(a.db.QueryRow(`SELECT `+sampleCols+` FROM samples WHERE sha256=?`, sha))
		if err == nil && !force && existing.Status != "error" {
			a.audit(r, u.ID, "upload_dedup", sha)
			writeJSON(w, http.StatusOK, map[string]any{"sample": existing, "cached": true})
			return
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			httpError(w, http.StatusInternalServerError, "db error")
			return
		}
		_, err = a.db.Exec(`INSERT INTO samples(sha256, filename, size, md5, sha1, status, uploaded_by, created_at)
			VALUES(?,?,?,?,?,'queued',?,unixepoch())
			ON CONFLICT(sha256) DO UPDATE SET status='queued', error=NULL, score=NULL, verdict=NULL,
			started_at=NULL, finished_at=NULL, filename=excluded.filename`,
			sha, name, n, md5s, sha1s, u.ID)
		if err != nil {
			httpError(w, http.StatusInternalServerError, "db error")
			return
		}
		if err := a.enqueue(r.Context(), sha, name, useVT); err != nil {
			_, _ = a.db.Exec(`UPDATE samples SET status='error', error='queue unavailable' WHERE sha256=?`, sha)
			httpError(w, http.StatusServiceUnavailable, "queue unavailable")
			return
		}
		a.audit(r, u.ID, "upload", sha+" "+name)
		s, _ := scanSample(a.db.QueryRow(`SELECT `+sampleCols+` FROM samples WHERE sha256=?`, sha))
		writeJSON(w, http.StatusAccepted, map[string]any{"sample": s, "cached": false})
		return
	}
	httpError(w, http.StatusBadRequest, "no file field in form")
}

func (a *App) handleRerun(w http.ResponseWriter, r *http.Request) {
	sha, ok := a.shaParam(w, r)
	if !ok {
		return
	}
	var name string
	if err := a.db.QueryRow(`SELECT filename FROM samples WHERE sha256=?`, sha).Scan(&name); err != nil {
		httpError(w, http.StatusNotFound, "not found")
		return
	}
	if _, err := os.Stat(a.samplePath(sha)); err != nil {
		httpError(w, http.StatusGone, "sample file missing")
		return
	}
	_, _ = a.db.Exec(`UPDATE samples SET status='queued', error=NULL, score=NULL, verdict=NULL, started_at=NULL, finished_at=NULL WHERE sha256=?`, sha)
	useVT := a.cfg.VTEnabled && r.URL.Query().Get("vt") != "0"
	if err := a.enqueue(r.Context(), sha, name, useVT); err != nil {
		httpError(w, http.StatusServiceUnavailable, "queue unavailable")
		return
	}
	a.audit(r, userFrom(r).ID, "rerun", sha)
	writeJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

func (a *App) handleListSamples(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	var rows *sql.Rows
	var err error
	if q == "" {
		rows, err = a.db.Query(`SELECT `+sampleCols+` FROM samples ORDER BY created_at DESC LIMIT ? OFFSET ?`, limit, offset)
	} else {
		lq := strings.ToLower(q)
		like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(q) + "%"
		rows, err = a.db.Query(`SELECT `+sampleCols+` FROM samples
			WHERE sha256 LIKE ? || '%' OR md5 = ? OR sha1 = ? OR filename LIKE ? ESCAPE '\' OR verdict LIKE ? ESCAPE '\'
			ORDER BY created_at DESC LIMIT ? OFFSET ?`, lq, lq, lq, like, like, limit, offset)
	}
	if err != nil {
		httpError(w, http.StatusInternalServerError, "db error")
		return
	}
	defer rows.Close()
	out := []*Sample{}
	for rows.Next() {
		s, err := scanSample(rows)
		if err != nil {
			httpError(w, http.StatusInternalServerError, "db error")
			return
		}
		out = append(out, s)
	}
	writeJSON(w, http.StatusOK, map[string]any{"samples": out})
}

func (a *App) handleGetSample(w http.ResponseWriter, r *http.Request) {
	sha, ok := a.shaParam(w, r)
	if !ok {
		return
	}
	s, err := scanSample(a.db.QueryRow(`SELECT `+sampleCols+` FROM samples WHERE sha256=?`, sha))
	if err != nil {
		httpError(w, http.StatusNotFound, "not found")
		return
	}
	writeJSON(w, http.StatusOK, s)
}

func (a *App) handleDeleteSample(w http.ResponseWriter, r *http.Request) {
	sha, ok := a.shaParam(w, r)
	if !ok {
		return
	}
	res, _ := a.db.Exec(`DELETE FROM samples WHERE sha256=?`, sha)
	if n, _ := res.RowsAffected(); n == 0 {
		httpError(w, http.StatusNotFound, "not found")
		return
	}
	_ = os.Remove(a.samplePath(sha))
	_ = os.RemoveAll(a.resultsDir(sha))
	_ = a.rdb.Del(r.Context(), "log:"+sha).Err()
	a.audit(r, userFrom(r).ID, "delete", sha)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// findResult returns the first file in the results dir whose name has prefix.
func (a *App) findResult(sha, prefix, suffix string) (string, bool) {
	ents, err := os.ReadDir(a.resultsDir(sha))
	if err != nil {
		return "", false
	}
	for _, e := range ents {
		if !e.IsDir() && strings.HasPrefix(e.Name(), prefix) && strings.HasSuffix(e.Name(), suffix) {
			return filepath.Join(a.resultsDir(sha), e.Name()), true
		}
	}
	return "", false
}

func serveResult(w http.ResponseWriter, r *http.Request, path, ctype string, attach bool) {
	f, err := os.Open(path)
	if err != nil {
		httpError(w, http.StatusNotFound, "not found")
		return
	}
	defer f.Close()
	st, _ := f.Stat()
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, max-age=60")
	if attach {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filepath.Base(path)))
	}
	http.ServeContent(w, r, "", st.ModTime(), f)
}

func (a *App) handleReport(w http.ResponseWriter, r *http.Request) {
	sha, ok := a.shaParam(w, r)
	if !ok {
		return
	}
	p, ok := a.findResult(sha, "malware_report_", ".md")
	if !ok {
		httpError(w, http.StatusNotFound, "report not ready")
		return
	}
	serveResult(w, r, p, "text/markdown; charset=utf-8", r.URL.Query().Get("download") == "1")
}

func (a *App) handleIOCs(w http.ResponseWriter, r *http.Request) {
	sha, ok := a.shaParam(w, r)
	if !ok {
		return
	}
	p, ok := a.findResult(sha, "IOCs_", ".json")
	if !ok {
		httpError(w, http.StatusNotFound, "IOCs not ready")
		return
	}
	serveResult(w, r, p, "application/json; charset=utf-8", r.URL.Query().Get("download") == "1")
}

func (a *App) handleListFiles(w http.ResponseWriter, r *http.Request) {
	sha, ok := a.shaParam(w, r)
	if !ok {
		return
	}
	ents, err := os.ReadDir(a.resultsDir(sha))
	type fileInfo struct {
		Name string `json:"name"`
		Size int64  `json:"size"`
	}
	out := []fileInfo{}
	if err == nil {
		for _, e := range ents {
			if info, err := e.Info(); err == nil && info.Mode().IsRegular() {
				out = append(out, fileInfo{e.Name(), info.Size()})
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": out})
}

func (a *App) handleGetFile(w http.ResponseWriter, r *http.Request) {
	sha, ok := a.shaParam(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	if name != filepath.Base(name) || strings.HasPrefix(name, ".") {
		httpError(w, http.StatusBadRequest, "invalid name")
		return
	}
	ctype := "text/plain; charset=utf-8"
	if strings.HasSuffix(name, ".json") {
		ctype = "application/json; charset=utf-8"
	}
	serveResult(w, r, filepath.Join(a.resultsDir(sha), name), ctype, true)
}

// handleEvents streams triage progress as Server-Sent Events. It subscribes
// first, then replays the stored log, so no line is lost between the two.
func (a *App) handleEvents(w http.ResponseWriter, r *http.Request) {
	sha, ok := a.shaParam(w, r)
	if !ok {
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		httpError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	ctx := r.Context()
	sub := a.rdb.Subscribe(ctx, "chan:"+sha)
	defer sub.Close()
	if _, err := sub.Receive(ctx); err != nil {
		httpError(w, http.StatusServiceUnavailable, "queue unavailable")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	send := func(raw string) { fmt.Fprintf(w, "data: %s\n\n", raw) }
	last := -1
	type evt struct {
		Type string `json:"type"`
		Seq  int    `json:"seq"`
	}
	if items, err := a.rdb.LRange(ctx, "log:"+sha, 0, -1).Result(); err == nil {
		for _, it := range items {
			var e evt
			if json.Unmarshal([]byte(it), &e) == nil {
				last = e.Seq
			}
			send(it)
		}
	}
	var status string
	_ = a.db.QueryRow(`SELECT status FROM samples WHERE sha256=?`, sha).Scan(&status)
	if status == "done" || status == "error" || status == "" {
		send(`{"type":"done","status":"` + status + `"}`)
		fl.Flush()
		return
	}
	fl.Flush()

	ch := sub.Channel()
	hb := time.NewTicker(15 * time.Second)
	defer hb.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-hb.C:
			fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		case m, ok := <-ch:
			if !ok {
				return
			}
			var e evt
			if json.Unmarshal([]byte(m.Payload), &e) != nil {
				continue
			}
			if e.Type == "log" && e.Seq <= last {
				continue
			}
			send(m.Payload)
			fl.Flush()
			if e.Type == "done" {
				return
			}
		}
	}
}
