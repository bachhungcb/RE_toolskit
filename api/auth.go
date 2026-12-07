package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"image/png"
	"net/http"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/argon2"
)

const sessionCookie = "rt_session"

type ctxKey int

const userKey ctxKey = 0

type User struct {
	ID          int64  `json:"id"`
	Username    string `json:"username"`
	MFAEnabled  bool   `json:"mfa_enabled"`
	sessionHash []byte
	mfaOK       bool
}

func userFrom(r *http.Request) *User { return r.Context().Value(userKey).(*User) }

// ── Password hashing (argon2id) ─────────────────────────────

const (
	argonTime    = 2
	argonMemory  = 64 * 1024
	argonThreads = 2
	argonKeyLen  = 32
)

func hashPassword(pw string) string {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	key := argon2.IDKey([]byte(pw), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
}

func verifyPassword(encoded, pw string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil {
		return false
	}
	got := argon2.IDKey([]byte(pw), salt, t, m, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// dummyHash keeps login timing equal whether or not the user exists.
var dummyHash = hashPassword("not-a-real-password-just-timing")

func validPassword(pw string) error {
	if len(pw) < 12 {
		return errors.New("password must be at least 12 characters")
	}
	if len(pw) > 256 {
		return errors.New("password too long")
	}
	return nil
}

// ── Secret encryption for TOTP seeds (AES-GCM, key derived from APP_SECRET) ──

func (a *App) seal(plain []byte) []byte {
	nonce := make([]byte, a.aead.NonceSize())
	_, _ = rand.Read(nonce)
	return a.aead.Seal(nonce, nonce, plain, nil)
}

func (a *App) open(sealed []byte) ([]byte, error) {
	ns := a.aead.NonceSize()
	if len(sealed) < ns {
		return nil, errors.New("sealed data too short")
	}
	return a.aead.Open(nil, sealed[:ns], sealed[ns:], nil)
}

// ── Sessions ────────────────────────────────────────────────

func hashToken(tok string) []byte {
	h := sha256.Sum256([]byte(tok))
	return h[:]
}

func (a *App) createSession(w http.ResponseWriter, r *http.Request, userID int64, mfaOK bool) error {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	tok := base64.RawURLEncoding.EncodeToString(raw)
	exp := time.Now().Add(a.cfg.SessionTTL)
	ua := r.UserAgent()
	if len(ua) > 256 {
		ua = ua[:256]
	}
	_, err := a.db.Exec(`INSERT INTO sessions(token_hash,user_id,mfa_ok,created_at,expires_at,ip,ua) VALUES(?,?,?,unixepoch(),?,?,?)`,
		hashToken(tok), userID, mfaOK, exp.Unix(), clientIP(r), ua)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: tok, Path: "/", Expires: exp,
		HttpOnly: true, Secure: a.cfg.CookieSecure, SameSite: http.SameSiteStrictMode,
	})
	return nil
}

func (a *App) clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: a.cfg.CookieSecure, SameSite: http.SameSiteStrictMode})
}

// requireAuth loads the session. If needMFA, a session that has not yet passed
// the TOTP step is rejected (it may only call /api/auth/mfa, /logout, /me).
func (a *App) requireAuth(next http.HandlerFunc, needMFA bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil || c.Value == "" {
			httpError(w, http.StatusUnauthorized, "not logged in")
			return
		}
		th := hashToken(c.Value)
		u := &User{sessionHash: th}
		err = a.db.QueryRow(`SELECT u.id, u.username, u.totp_enabled, s.mfa_ok FROM sessions s JOIN users u ON u.id = s.user_id
			WHERE s.token_hash = ? AND s.expires_at > unixepoch()`, th).Scan(&u.ID, &u.Username, &u.MFAEnabled, &u.mfaOK)
		if err != nil {
			a.clearCookie(w)
			httpError(w, http.StatusUnauthorized, "session expired")
			return
		}
		if needMFA && !u.mfaOK {
			httpError(w, http.StatusUnauthorized, "mfa required")
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), userKey, u)))
	})
}

// ── Handlers ────────────────────────────────────────────────

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !a.limiter.Allow("login:"+clientIP(r), 10, 5) {
		httpError(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	var req struct{ Username, Password string }
	if err := readJSON(r, &req); err != nil {
		httpError(w, http.StatusBadRequest, "bad request")
		return
	}
	var (
		id                int64
		pwHash            string
		mfa               bool
		failed, lockUntil int64
	)
	err := a.db.QueryRow(`SELECT id, pw_hash, totp_enabled, failed_logins, locked_until FROM users WHERE username = ?`,
		req.Username).Scan(&id, &pwHash, &mfa, &failed, &lockUntil)
	if errors.Is(err, sql.ErrNoRows) {
		verifyPassword(dummyHash, req.Password)
		httpError(w, http.StatusUnauthorized, "invalid username or password")
		return
	} else if err != nil {
		httpError(w, http.StatusInternalServerError, "db error")
		return
	}
	if lockUntil > time.Now().Unix() {
		httpError(w, http.StatusTooManyRequests, "account temporarily locked")
		return
	}
	if !verifyPassword(pwHash, req.Password) {
		failed++
		lock := int64(0)
		if failed >= 5 {
			lock = time.Now().Add(15 * time.Minute).Unix()
			failed = 0
		}
		_, _ = a.db.Exec(`UPDATE users SET failed_logins=?, locked_until=? WHERE id=?`, failed, lock, id)
		a.audit(r, id, "login_failed", "")
		httpError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	_, _ = a.db.Exec(`UPDATE users SET failed_logins=0, locked_until=0 WHERE id=?`, id)
	if err := a.createSession(w, r, id, !mfa); err != nil {
		httpError(w, http.StatusInternalServerError, "session error")
		return
	}
	a.audit(r, id, "login_password_ok", "")
	writeJSON(w, http.StatusOK, map[string]bool{"mfa_required": mfa})
}

var totpOpts = totp.ValidateOpts{Period: 30, Skew: 0, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1}

// checkTOTP validates code against secret within ±1 step and returns the
// matched time step, so callers can reject replays of an already-used code.
func checkTOTP(secret, code string, lastStep int64) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return 0, false
	}
	now := time.Now().Unix() / 30
	for _, d := range []int64{-1, 0, 1} {
		step := now + d
		want, err := totp.GenerateCodeCustom(secret, time.Unix(step*30, 0), totpOpts)
		if err == nil && subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 && step > lastStep {
			return step, true
		}
	}
	return 0, false
}

func (a *App) verifyUserTOTP(userID int64, code string) bool {
	var sealed []byte
	var last int64
	if err := a.db.QueryRow(`SELECT totp_secret, totp_last_step FROM users WHERE id=? AND totp_enabled=1`, userID).
		Scan(&sealed, &last); err != nil {
		return false
	}
	secret, err := a.open(sealed)
	if err != nil {
		return false
	}
	step, ok := checkTOTP(string(secret), code, last)
	if ok {
		_, _ = a.db.Exec(`UPDATE users SET totp_last_step=? WHERE id=?`, step, userID)
	}
	return ok
}

func (a *App) handleMFAVerify(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	if !a.limiter.Allow(fmt.Sprintf("mfa:%d", u.ID), 5, 3) {
		httpError(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	var req struct{ Code string }
	if err := readJSON(r, &req); err != nil {
		httpError(w, http.StatusBadRequest, "bad request")
		return
	}
	if !a.verifyUserTOTP(u.ID, req.Code) {
		a.audit(r, u.ID, "mfa_failed", "")
		httpError(w, http.StatusUnauthorized, "invalid code")
		return
	}
	// Rotate the session token once MFA passes.
	_, _ = a.db.Exec(`DELETE FROM sessions WHERE token_hash=?`, u.sessionHash)
	if err := a.createSession(w, r, u.ID, true); err != nil {
		httpError(w, http.StatusInternalServerError, "session error")
		return
	}
	a.audit(r, u.ID, "login_mfa_ok", "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	_, _ = a.db.Exec(`DELETE FROM sessions WHERE token_hash=?`, userFrom(r).sessionHash)
	a.clearCookie(w)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleMe(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"username": u.Username, "mfa_enabled": u.MFAEnabled, "mfa_pending": !u.mfaOK, "vt_enabled": a.cfg.VTEnabled,
	})
}

func (a *App) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	var req struct{ Old, New string }
	if err := readJSON(r, &req); err != nil {
		httpError(w, http.StatusBadRequest, "bad request")
		return
	}
	var pwHash string
	_ = a.db.QueryRow(`SELECT pw_hash FROM users WHERE id=?`, u.ID).Scan(&pwHash)
	if !verifyPassword(pwHash, req.Old) {
		httpError(w, http.StatusUnauthorized, "wrong current password")
		return
	}
	if err := validPassword(req.New); err != nil {
		httpError(w, http.StatusBadRequest, err.Error())
		return
	}
	_, _ = a.db.Exec(`UPDATE users SET pw_hash=? WHERE id=?`, hashPassword(req.New), u.ID)
	_, _ = a.db.Exec(`DELETE FROM sessions WHERE user_id=? AND token_hash<>?`, u.ID, u.sessionHash)
	a.audit(r, u.ID, "password_changed", "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleMFASetup(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	if u.MFAEnabled {
		httpError(w, http.StatusConflict, "MFA already enabled")
		return
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "RE Toolkit", AccountName: u.Username})
	if err != nil {
		httpError(w, http.StatusInternalServerError, "totp error")
		return
	}
	_, _ = a.db.Exec(`UPDATE users SET totp_pending=? WHERE id=?`, a.seal([]byte(key.Secret())), u.ID)
	img, _ := key.Image(220, 220)
	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	writeJSON(w, http.StatusOK, map[string]string{
		"secret":      key.Secret(),
		"otpauth_url": key.URL(),
		"qr_png":      "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes()),
	})
}

func (a *App) handleMFAEnable(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	var req struct{ Code string }
	if err := readJSON(r, &req); err != nil {
		httpError(w, http.StatusBadRequest, "bad request")
		return
	}
	var sealed []byte
	if err := a.db.QueryRow(`SELECT totp_pending FROM users WHERE id=?`, u.ID).Scan(&sealed); err != nil || sealed == nil {
		httpError(w, http.StatusBadRequest, "run MFA setup first")
		return
	}
	secret, err := a.open(sealed)
	if err != nil {
		httpError(w, http.StatusInternalServerError, "secret error")
		return
	}
	step, ok := checkTOTP(string(secret), req.Code, 0)
	if !ok {
		httpError(w, http.StatusUnauthorized, "invalid code")
		return
	}
	_, _ = a.db.Exec(`UPDATE users SET totp_secret=totp_pending, totp_pending=NULL, totp_enabled=1, totp_last_step=? WHERE id=?`, step, u.ID)
	_, _ = a.db.Exec(`DELETE FROM sessions WHERE user_id=? AND token_hash<>?`, u.ID, u.sessionHash)
	a.audit(r, u.ID, "mfa_enabled", "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleMFADisable(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	var req struct{ Password, Code string }
	if err := readJSON(r, &req); err != nil {
		httpError(w, http.StatusBadRequest, "bad request")
		return
	}
	var pwHash string
	_ = a.db.QueryRow(`SELECT pw_hash FROM users WHERE id=?`, u.ID).Scan(&pwHash)
	if !verifyPassword(pwHash, req.Password) || !a.verifyUserTOTP(u.ID, req.Code) {
		httpError(w, http.StatusUnauthorized, "wrong password or code")
		return
	}
	_, _ = a.db.Exec(`UPDATE users SET totp_secret=NULL, totp_enabled=0, totp_last_step=0 WHERE id=?`, u.ID)
	a.audit(r, u.ID, "mfa_disabled", "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
