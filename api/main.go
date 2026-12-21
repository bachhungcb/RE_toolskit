// Command api is the HTTP backend of RE Toolkit: auth (password + TOTP MFA),
// sample upload, job queueing to the Python triage workers, and result serving.
package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/redis/go-redis/v9"
)

type Config struct {
	Addr           string
	DataDir        string
	RedisAddr      string
	AppSecret      string
	MaxUploadBytes int64
	CookieSecure   bool
	SessionTTL     time.Duration
	VTEnabled      bool
	MaxDumpBytes   int64
	KeepDumps      bool
	// Most domains/IPs accepted in one assessment job.
	IntelMaxTargets int
	// Shared secret of the dynamic-analysis sandbox agent (empty = feature off).
	DynAgentToken string
	// Largest result zip the agent may upload.
	DynMaxResultBytes int64
}

type App struct {
	cfg     Config
	db      *sql.DB
	rdb     *redis.Client
	aead    cipher.AEAD
	limiter *RateLimiter
	log     *slog.Logger
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func loadConfig() Config {
	maxMB, _ := strconv.ParseInt(env("MAX_UPLOAD_MB", "100"), 10, 64)
	ttlH, _ := strconv.Atoi(env("SESSION_TTL_HOURS", "12"))
	dumpGB, _ := strconv.ParseInt(env("MAX_DUMP_GB", "16"), 10, 64)
	intelMax, _ := strconv.Atoi(env("INTEL_MAX_TARGETS", "200"))
	if intelMax <= 0 || intelMax > 1000 {
		intelMax = 200
	}
	dynMB, _ := strconv.ParseInt(env("DYN_MAX_RESULT_MB", "100"), 10, 64)
	if dynMB <= 0 || dynMB > 1024 {
		dynMB = 100
	}
	return Config{
		Addr:              env("LISTEN_ADDR", ":8080"),
		DataDir:           env("DATA_DIR", "/data"),
		RedisAddr:         env("REDIS_ADDR", "redis:6379"),
		AppSecret:         os.Getenv("APP_SECRET"),
		MaxUploadBytes:    maxMB << 20,
		CookieSecure:      env("COOKIE_SECURE", "true") == "true",
		SessionTTL:        time.Duration(ttlH) * time.Hour,
		VTEnabled:         env("VT_ENABLED", "false") == "true",
		MaxDumpBytes:      dumpGB << 30,
		KeepDumps:         env("KEEP_DUMPS", "false") == "true",
		IntelMaxTargets:   intelMax,
		DynAgentToken:     os.Getenv("DYN_AGENT_TOKEN"),
		DynMaxResultBytes: dynMB << 20,
	}
}

func newApp(cfg Config) (*App, error) {
	if len(cfg.AppSecret) < 32 {
		return nil, errors.New("APP_SECRET must be set (at least 32 characters)")
	}
	for _, d := range []string{"db", "samples", "results", "tmp", "uploads", "inbox", "intel"} {
		if err := os.MkdirAll(filepath.Join(cfg.DataDir, d), 0o750); err != nil {
			return nil, err
		}
	}
	db, err := openDB(filepath.Join(cfg.DataDir, "db", "app.db"))
	if err != nil {
		return nil, err
	}
	key := sha256.Sum256([]byte("re-toolkit/totp/" + cfg.AppSecret))
	block, _ := aes.NewCipher(key[:])
	aead, _ := cipher.NewGCM(block)
	return &App{
		cfg:     cfg,
		db:      db,
		rdb:     redis.NewClient(&redis.Options{Addr: cfg.RedisAddr}),
		aead:    aead,
		limiter: NewRateLimiter(),
		log:     slog.New(slog.NewJSONHandler(os.Stdout, nil)),
	}, nil
}

func main() {
	cfg := loadConfig()
	app, err := newApp(cfg)
	if err != nil {
		slog.Error("startup", "err", err)
		os.Exit(1)
	}
	defer app.db.Close()

	if len(os.Args) > 1 {
		os.Exit(app.runCLI(os.Args[1:]))
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go app.consumeEvents(ctx)
	go app.requeueUnfinished(ctx)
	go app.janitor(ctx)
	go app.consumeIntelEvents(ctx)
	go app.requeueIntel(ctx)

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           app.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		// No WriteTimeout: SSE streams are long-lived. Uploads are bounded by MaxBytesReader.
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	app.log.Info("listening", "addr", cfg.Addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		app.log.Error("server", "err", err)
		os.Exit(1)
	}
}

func (a *App) routes() http.Handler {
	mux := http.NewServeMux()
	auth := func(h http.HandlerFunc) http.Handler { return a.requireAuth(h, true) }

	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })

	mux.HandleFunc("POST /api/auth/login", a.handleLogin)
	mux.Handle("POST /api/auth/mfa", a.requireAuth(a.handleMFAVerify, false))
	mux.Handle("POST /api/auth/logout", a.requireAuth(a.handleLogout, false))
	mux.Handle("GET /api/me", a.requireAuth(a.handleMe, false))
	mux.Handle("POST /api/me/password", auth(a.handleChangePassword))
	mux.Handle("POST /api/mfa/setup", auth(a.handleMFASetup))
	mux.Handle("POST /api/mfa/enable", auth(a.handleMFAEnable))
	mux.Handle("POST /api/mfa/disable", auth(a.handleMFADisable))

	mux.Handle("GET /api/samples", auth(a.handleListSamples))
	mux.Handle("POST /api/samples", auth(a.handleUpload))
	mux.Handle("GET /api/samples/{sha}", auth(a.handleGetSample))
	mux.Handle("DELETE /api/samples/{sha}", auth(a.handleDeleteSample))
	mux.Handle("POST /api/samples/{sha}/rerun", auth(a.handleRerun))
	mux.Handle("GET /api/samples/{sha}/events", auth(a.handleEvents))
	mux.Handle("GET /api/samples/{sha}/report", auth(a.handleReport))
	mux.Handle("GET /api/samples/{sha}/iocs", auth(a.handleIOCs))
	mux.Handle("GET /api/samples/{sha}/ida", auth(a.handleIDA))
	mux.Handle("GET /api/samples/{sha}/files", auth(a.handleListFiles))
	mux.Handle("GET /api/samples/{sha}/files/{name}", auth(a.handleGetFile))

	// Resumable chunked uploads (memory dumps, large files) and server-side inbox.
	mux.Handle("POST /api/uploads", auth(a.handleUploadInit))
	mux.Handle("GET /api/uploads/{id}", auth(a.handleUploadStatus))
	mux.Handle("PUT /api/uploads/{id}", auth(a.handleUploadChunk))
	mux.Handle("POST /api/uploads/{id}/complete", auth(a.handleUploadComplete))
	mux.Handle("DELETE /api/uploads/{id}", auth(a.handleUploadAbort))
	mux.Handle("GET /api/inbox", auth(a.handleInboxList))
	mux.Handle("POST /api/inbox/import", auth(a.handleInboxImport))
	mux.Handle("GET /api/limits", auth(a.handleLimits))

	// Domain / IP threat assessment (intel worker).
	mux.Handle("GET /api/intel", auth(a.handleIntelList))
	mux.Handle("POST /api/intel", auth(a.handleIntelCreate))
	mux.Handle("GET /api/intel/sources", auth(a.handleIntelSources))
	mux.Handle("GET /api/intel/{id}", auth(a.handleIntelGet))
	mux.Handle("DELETE /api/intel/{id}", auth(a.handleIntelDelete))
	mux.Handle("GET /api/intel/{id}/{file}", auth(a.handleIntelFile))

	// Dynamic analysis: started from the UI, executed by the sandbox agent on the analyst's PC.
	mux.Handle("GET /api/dynamic/status", auth(a.handleDynStatus))
	mux.Handle("DELETE /api/dynamic/{id}", auth(a.handleDynCancel))
	mux.Handle("POST /api/samples/{sha}/dynamic", auth(a.handleDynCreate))
	mux.Handle("GET /api/samples/{sha}/dynamic", auth(a.handleDynGet))
	mux.Handle("GET /api/samples/{sha}/dynamic/files/{name}", auth(a.handleDynFile))
	mux.Handle("POST /api/agent/claim", a.requireAgent(a.handleAgentClaim))
	mux.Handle("POST /api/agent/jobs/{id}/progress", a.requireAgent(a.handleAgentProgress))
	mux.Handle("GET /api/agent/jobs/{id}/sample", a.requireAgent(a.handleAgentSample))
	mux.Handle("POST /api/agent/jobs/{id}/fail", a.requireAgent(a.handleAgentFail))
	mux.Handle("PUT /api/agent/jobs/{id}/result", a.requireAgent(a.handleAgentResult))

	return a.csrf(mux)
}

// csrf rejects state-changing requests that lack the custom header. Browsers
// cannot send custom headers cross-origin without a CORS preflight, which this
// API never grants; combined with SameSite=Strict cookies this blocks CSRF.
func (a *App) csrf(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("X-Requested-With") != "re-toolkit" {
			httpError(w, http.StatusForbidden, "missing CSRF header")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// janitor removes expired sessions and stale temp uploads.
func (a *App) janitor(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_, _ = a.db.Exec(`DELETE FROM sessions WHERE expires_at < ?`, time.Now().Unix())
			a.limiter.Sweep()
			// Stale single-shot temp files after 1h, abandoned chunked uploads after 24h.
			for dir, maxAge := range map[string]time.Duration{"tmp": time.Hour, "uploads": 24 * time.Hour} {
				p := filepath.Join(a.cfg.DataDir, dir)
				if ents, err := os.ReadDir(p); err == nil {
					for _, e := range ents {
						if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > maxAge {
							_ = os.Remove(filepath.Join(p, e.Name()))
						}
					}
				}
			}
		}
	}
}
