package main

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"
)

// Resumable chunked uploads for multi-GB memory dumps.
//
//	POST   /api/uploads                {filename,size,kind}  -> {id, chunk_size, offset}
//	GET    /api/uploads/{id}                                  -> {offset, size}
//	PUT    /api/uploads/{id}?offset=N  raw chunk body         -> {offset}
//	POST   /api/uploads/{id}/complete?force=1                 -> same as POST /api/samples
//	DELETE /api/uploads/{id}
//
// Chunks must arrive in order; the hash state (SHA-256/SHA-1/MD5) is updated
// as they land and saved next to the partial file, so completing a 16 GB dump
// is instant and an upload can resume after a network drop or an API restart.

const chunkSize = 32 << 20

var uploadIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

type uploadMeta struct {
	ID       string `json:"id"`
	Filename string `json:"filename"`
	Size     int64  `json:"size"`
	Kind     string `json:"kind"`
	UserID   int64  `json:"user_id"`
	Offset   int64  `json:"offset"`
	// Marshalled hash states at Offset.
	SHA256 []byte `json:"sha256_state"`
	SHA1   []byte `json:"sha1_state"`
	MD5    []byte `json:"md5_state"`
}

var uploadLocks sync.Map // id -> *sync.Mutex

func lockUpload(id string) func() {
	m, _ := uploadLocks.LoadOrStore(id, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func (a *App) uploadPaths(id string) (part, meta string) {
	base := filepath.Join(a.cfg.DataDir, "uploads", id)
	return base + ".part", base + ".json"
}

func (a *App) loadUpload(id string) (*uploadMeta, error) {
	_, metaPath := a.uploadPaths(id)
	b, err := os.ReadFile(metaPath)
	if err != nil {
		return nil, err
	}
	var m uploadMeta
	return &m, json.Unmarshal(b, &m)
}

func (a *App) saveUpload(m *uploadMeta) error {
	_, metaPath := a.uploadPaths(m.ID)
	b, _ := json.Marshal(m)
	tmp := metaPath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, metaPath)
}

func marshalHash(h hash.Hash) []byte {
	b, _ := h.(encoding.BinaryMarshaler).MarshalBinary()
	return b
}

func restoreHash(h hash.Hash, state []byte) (hash.Hash, error) {
	if len(state) == 0 {
		return h, nil
	}
	return h, h.(encoding.BinaryUnmarshaler).UnmarshalBinary(state)
}

func (a *App) limitFor(kind string) int64 {
	if kind == kindMemory {
		return a.cfg.MaxDumpBytes
	}
	return a.cfg.MaxUploadBytes
}

func (a *App) handleLimits(w http.ResponseWriter, r *http.Request) {
	free, _ := freeBytes(a.cfg.DataDir)
	writeJSON(w, http.StatusOK, map[string]any{
		"max_upload_bytes": a.cfg.MaxUploadBytes,
		"max_dump_bytes":   a.cfg.MaxDumpBytes,
		"chunk_size":       chunkSize,
		"free_bytes":       free,
		"keep_dumps":       a.cfg.KeepDumps,
	})
}

// ensureSpace refuses work that would leave less than 2 GB free on the data disk.
func (a *App) ensureSpace(w http.ResponseWriter, need int64) bool {
	free, err := freeBytes(a.cfg.DataDir)
	if err == nil && free-need < 2<<30 {
		httpError(w, http.StatusInsufficientStorage,
			fmt.Sprintf("not enough disk space: %d GB free, %d GB needed (+2 GB reserve)", free>>30, need>>30))
		return false
	}
	return true
}

func (a *App) handleUploadInit(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	var req struct {
		Filename string `json:"filename"`
		Size     int64  `json:"size"`
		Kind     string `json:"kind"`
	}
	if err := readJSON(r, &req); err != nil {
		httpError(w, http.StatusBadRequest, "bad request")
		return
	}
	if req.Kind != kindMemory {
		req.Kind = kindFile
	}
	if req.Size <= 0 {
		httpError(w, http.StatusBadRequest, "empty file")
		return
	}
	if lim := a.limitFor(req.Kind); req.Size > lim {
		httpError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("file exceeds %d MB", lim>>20))
		return
	}
	if !a.ensureSpace(w, req.Size) {
		return
	}
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	m := &uploadMeta{
		ID: hex.EncodeToString(raw), Filename: sanitizeName(req.Filename), Size: req.Size, Kind: req.Kind, UserID: u.ID,
		SHA256: marshalHash(sha256.New()), SHA1: marshalHash(sha1.New()), MD5: marshalHash(md5.New()),
	}
	part, _ := a.uploadPaths(m.ID)
	f, err := os.OpenFile(part, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		httpError(w, http.StatusInternalServerError, "storage error")
		return
	}
	f.Close()
	if err := a.saveUpload(m); err != nil {
		httpError(w, http.StatusInternalServerError, "storage error")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": m.ID, "chunk_size": chunkSize, "offset": 0})
}

// uploadFor loads an upload owned by the caller.
func (a *App) uploadFor(w http.ResponseWriter, r *http.Request) (*uploadMeta, bool) {
	id := r.PathValue("id")
	if !uploadIDRe.MatchString(id) {
		httpError(w, http.StatusBadRequest, "invalid upload id")
		return nil, false
	}
	m, err := a.loadUpload(id)
	if err != nil || m.UserID != userFrom(r).ID {
		httpError(w, http.StatusNotFound, "upload not found (expired?)")
		return nil, false
	}
	return m, true
}

func (a *App) handleUploadStatus(w http.ResponseWriter, r *http.Request) {
	m, ok := a.uploadFor(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": m.ID, "offset": m.Offset, "size": m.Size, "chunk_size": chunkSize})
}

func (a *App) handleUploadChunk(w http.ResponseWriter, r *http.Request) {
	m, ok := a.uploadFor(w, r)
	if !ok {
		return
	}
	defer lockUpload(m.ID)()
	if m, ok = a.uploadFor(w, r); !ok { // re-read under the lock
		return
	}
	off, err := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
	if err != nil || off != m.Offset {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "offset mismatch", "offset": m.Offset})
		return
	}
	remaining := m.Size - m.Offset
	if remaining <= 0 {
		writeJSON(w, http.StatusOK, map[string]any{"offset": m.Offset})
		return
	}
	limit := int64(chunkSize)
	if remaining < limit {
		limit = remaining
	}

	hs, err1 := restoreHash(sha256.New(), m.SHA256)
	h1, err2 := restoreHash(sha1.New(), m.SHA1)
	h5, err3 := restoreHash(md5.New(), m.MD5)
	if err1 != nil || err2 != nil || err3 != nil {
		httpError(w, http.StatusInternalServerError, "corrupt upload state; restart the upload")
		return
	}
	part, _ := a.uploadPaths(m.ID)
	f, err := os.OpenFile(part, os.O_WRONLY, 0o640)
	if err != nil {
		httpError(w, http.StatusInternalServerError, "storage error")
		return
	}
	defer f.Close()
	// Drop any bytes past the committed offset (a previous chunk that failed half way).
	if err := f.Truncate(m.Offset); err != nil {
		httpError(w, http.StatusInternalServerError, "storage error")
		return
	}
	if _, err := f.Seek(m.Offset, io.SeekStart); err != nil {
		httpError(w, http.StatusInternalServerError, "storage error")
		return
	}
	body := http.MaxBytesReader(w, r.Body, limit)
	n, err := io.Copy(io.MultiWriter(f, hs, h1, h5), body)
	if err != nil {
		// Nothing committed: the next PUT at the same offset truncates and retries.
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "chunk interrupted: " + err.Error(), "offset": m.Offset})
		return
	}
	if n == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "empty chunk", "offset": m.Offset})
		return
	}
	m.Offset += n
	m.SHA256, m.SHA1, m.MD5 = marshalHash(hs), marshalHash(h1), marshalHash(h5)
	if err := a.saveUpload(m); err != nil {
		httpError(w, http.StatusInternalServerError, "storage error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"offset": m.Offset})
}

func (a *App) handleUploadComplete(w http.ResponseWriter, r *http.Request) {
	m, ok := a.uploadFor(w, r)
	if !ok {
		return
	}
	unlock := lockUpload(m.ID)
	defer unlock()
	if m, ok = a.uploadFor(w, r); !ok {
		return
	}
	if m.Offset != m.Size {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "upload incomplete", "offset": m.Offset})
		return
	}
	hs, _ := restoreHash(sha256.New(), m.SHA256)
	h1, _ := restoreHash(sha1.New(), m.SHA1)
	h5, _ := restoreHash(md5.New(), m.MD5)
	part, metaPath := a.uploadPaths(m.ID)
	_ = os.Remove(metaPath)
	uploadLocks.Delete(m.ID)
	a.registerSample(w, r, newSample{
		tmpPath: part, name: m.Filename, size: m.Size, kind: m.Kind,
		sha256: hex.EncodeToString(hs.Sum(nil)), sha1: hex.EncodeToString(h1.Sum(nil)), md5: hex.EncodeToString(h5.Sum(nil)),
		force: r.URL.Query().Get("force") == "1", vt: a.cfg.VTEnabled && m.Kind == kindFile && r.URL.Query().Get("vt") != "0",
	})
}

func (a *App) handleUploadAbort(w http.ResponseWriter, r *http.Request) {
	m, ok := a.uploadFor(w, r)
	if !ok {
		return
	}
	defer lockUpload(m.ID)()
	part, metaPath := a.uploadPaths(m.ID)
	_ = os.Remove(part)
	_ = os.Remove(metaPath)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ── Inbox: files copied to the VPS with scp/rsync into ./data/inbox ──

type inboxFile struct {
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	ModTime int64  `json:"mtime"`
}

func (a *App) inboxDir() string { return filepath.Join(a.cfg.DataDir, "inbox") }

func (a *App) handleInboxList(w http.ResponseWriter, r *http.Request) {
	out := []inboxFile{}
	ents, err := os.ReadDir(a.inboxDir())
	if err == nil {
		for _, e := range ents {
			info, err := e.Info()
			if err != nil || !info.Mode().IsRegular() || e.Name()[0] == '.' {
				continue
			}
			out = append(out, inboxFile{e.Name(), info.Size(), info.ModTime().Unix()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ModTime > out[j].ModTime })
	writeJSON(w, http.StatusOK, map[string]any{"files": out, "path": "data/inbox"})
}

// handleInboxImport hashes a file from the inbox and moves it into the sample
// store (same filesystem: a rename, no copy). Hashing a 16 GB dump takes
// roughly 15-60 s depending on disk speed.
func (a *App) handleInboxImport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name  string `json:"name"`
		Kind  string `json:"kind"`
		Force bool   `json:"force"`
	}
	if err := readJSON(r, &req); err != nil {
		httpError(w, http.StatusBadRequest, "bad request")
		return
	}
	if req.Name == "" || req.Name != filepath.Base(req.Name) || req.Name[0] == '.' {
		httpError(w, http.StatusBadRequest, "invalid name")
		return
	}
	if req.Kind != kindFile {
		req.Kind = kindMemory
	}
	src := filepath.Join(a.inboxDir(), req.Name)
	unlock := lockUpload("inbox:" + req.Name)
	defer unlock()
	f, err := os.Open(src)
	if err != nil {
		httpError(w, http.StatusNotFound, "file not found in inbox")
		return
	}
	st, _ := f.Stat()
	if !st.Mode().IsRegular() || st.Size() == 0 {
		f.Close()
		httpError(w, http.StatusBadRequest, "not a regular, non-empty file")
		return
	}
	if lim := a.limitFor(req.Kind); st.Size() > lim {
		f.Close()
		httpError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("file exceeds %d MB", lim>>20))
		return
	}
	started := time.Now()
	hs, h1, h5 := sha256.New(), sha1.New(), md5.New()
	_, err = io.CopyBuffer(io.MultiWriter(hs, h1, h5), f, make([]byte, 4<<20))
	f.Close()
	if err != nil {
		httpError(w, http.StatusInternalServerError, "read error: "+err.Error())
		return
	}
	a.log.Info("inbox file hashed", "name", req.Name, "bytes", st.Size(), "took", time.Since(started).String())

	// Move into tmp first so registerSample can rename it like any upload.
	tmp := filepath.Join(a.cfg.DataDir, "tmp", "inbox-"+hex.EncodeToString(hs.Sum(nil))[:16])
	if err := os.Rename(src, tmp); err != nil {
		if errors.Is(err, os.ErrPermission) {
			httpError(w, http.StatusForbidden, "cannot move file out of inbox: data/inbox must be writable by uid 10001")
			return
		}
		httpError(w, http.StatusInternalServerError, "move failed: "+err.Error())
		return
	}
	a.registerSample(w, r, newSample{
		tmpPath: tmp, name: sanitizeName(req.Name), size: st.Size(), kind: req.Kind,
		sha256: hex.EncodeToString(hs.Sum(nil)), sha1: hex.EncodeToString(h1.Sum(nil)), md5: hex.EncodeToString(h5.Sum(nil)),
		force: req.Force, vt: a.cfg.VTEnabled && req.Kind == kindFile,
	})
}
