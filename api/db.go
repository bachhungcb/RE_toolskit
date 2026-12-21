package main

import (
	"database/sql"
	"encoding/json"
	"net/http"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS users(
	id             INTEGER PRIMARY KEY,
	username       TEXT UNIQUE NOT NULL COLLATE NOCASE,
	pw_hash        TEXT NOT NULL,
	totp_secret    BLOB,
	totp_pending   BLOB,
	totp_enabled   INTEGER NOT NULL DEFAULT 0,
	totp_last_step INTEGER NOT NULL DEFAULT 0,
	failed_logins  INTEGER NOT NULL DEFAULT 0,
	locked_until   INTEGER NOT NULL DEFAULT 0,
	created_at     INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions(
	token_hash BLOB PRIMARY KEY,
	user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	mfa_ok     INTEGER NOT NULL,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL,
	ip         TEXT,
	ua         TEXT
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS samples(
	sha256      TEXT PRIMARY KEY,
	filename    TEXT NOT NULL,
	size        INTEGER NOT NULL,
	md5         TEXT,
	sha1        TEXT,
	kind        TEXT NOT NULL DEFAULT 'file',
	file_type   TEXT,
	score       INTEGER,
	verdict     TEXT,
	status      TEXT NOT NULL,
	error       TEXT,
	uploaded_by INTEGER,
	created_at  INTEGER NOT NULL,
	started_at  INTEGER,
	finished_at INTEGER
);
CREATE INDEX IF NOT EXISTS samples_created ON samples(created_at DESC);
CREATE INDEX IF NOT EXISTS samples_md5 ON samples(md5);
CREATE INDEX IF NOT EXISTS samples_sha1 ON samples(sha1);
CREATE TABLE IF NOT EXISTS intel_jobs(
	id          TEXT PRIMARY KEY,
	title       TEXT NOT NULL,
	targets     TEXT NOT NULL,
	count       INTEGER NOT NULL,
	status      TEXT NOT NULL,
	error       TEXT,
	summary     TEXT,
	vt          INTEGER NOT NULL DEFAULT 1,
	probe       INTEGER NOT NULL DEFAULT 1,
	created_by  INTEGER,
	created_at  INTEGER NOT NULL,
	started_at  INTEGER,
	finished_at INTEGER
);
CREATE INDEX IF NOT EXISTS intel_jobs_created ON intel_jobs(created_at DESC);
CREATE TABLE IF NOT EXISTS dynamic_jobs(
	id          TEXT PRIMARY KEY,
	sha256      TEXT NOT NULL,
	status      TEXT NOT NULL,
	options     TEXT NOT NULL,
	progress    TEXT,
	error       TEXT,
	agent       TEXT,
	score       INTEGER,
	verdict     TEXT,
	created_by  INTEGER,
	created_at  INTEGER NOT NULL,
	claimed_at  INTEGER,
	finished_at INTEGER
);
CREATE INDEX IF NOT EXISTS dynamic_jobs_sha ON dynamic_jobs(sha256, created_at DESC);
CREATE INDEX IF NOT EXISTS dynamic_jobs_status ON dynamic_jobs(status, created_at);
CREATE TABLE IF NOT EXISTS audit(
	id      INTEGER PRIMARY KEY,
	user_id INTEGER,
	action  TEXT NOT NULL,
	detail  TEXT,
	ip      TEXT,
	ts      INTEGER NOT NULL
);
`

func openDB(path string) (*sql.DB, error) {
	dsn := "file:" + path +
		"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)" +
		"&_pragma=synchronous(NORMAL)&_pragma=temp_store(MEMORY)&_pragma=mmap_size(268435456)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(8)
	if _, err := db.Exec(schema); err != nil {
		return nil, err
	}
	if err := migrate(db); err != nil {
		return nil, err
	}
	return db, nil
}

// migrate adds columns introduced after the first release.
func migrate(db *sql.DB) error {
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM pragma_table_info('samples') WHERE name='kind'`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if _, err := db.Exec(`ALTER TABLE samples ADD COLUMN kind TEXT NOT NULL DEFAULT 'file'`); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) audit(r *http.Request, userID int64, action, detail string) {
	_, _ = a.db.Exec(`INSERT INTO audit(user_id, action, detail, ip, ts) VALUES(?,?,?,?,unixepoch())`,
		userID, action, detail, clientIP(r))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func httpError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// clientIP trusts X-Forwarded-For only from the reverse proxy (nginx), which
// overwrites it; the API port is not published outside the Docker network.
func clientIP(r *http.Request) string {
	if ip := r.Header.Get("X-Forwarded-For"); ip != "" {
		for i := 0; i < len(ip); i++ {
			if ip[i] == ',' {
				return ip[:i]
			}
		}
		return ip
	}
	host := r.RemoteAddr
	for i := len(host) - 1; i >= 0; i-- {
		if host[i] == ':' {
			return host[:i]
		}
	}
	return host
}
