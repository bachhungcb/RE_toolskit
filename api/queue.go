package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	queueKey      = "triage:queue"  // API -> file worker jobs
	memQueueKey   = "mem:queue"     // API -> memory (Volatility 3) worker jobs
	toolsQueueKey = "tools:queue"   // API -> external-tool worker jobs (artifacts)
	idaQueueKey   = "ida:queue"     // file worker -> IDA Pro worker (PE/ELF, optional stage)
	eventsKey     = "triage:events" // worker -> API status changes
)

type job struct {
	SHA256   string `json:"sha256"`
	Filename string `json:"filename"`
	Kind     string `json:"kind"`
	MD5      string `json:"md5,omitempty"`
	SHA1     string `json:"sha1,omitempty"`
	VT       bool   `json:"vt"`
}

type workerEvent struct {
	SHA256  string `json:"sha256"`
	Status  string `json:"status"` // running | done | error
	Error   string `json:"error,omitempty"`
	Summary *struct {
		Score    int    `json:"score"`
		Verdict  string `json:"verdict"`
		FileType string `json:"file_type"`
	} `json:"summary,omitempty"`
}

// queueFor picks the worker queue: file samples -> triage worker, memory
// dumps -> Volatility worker, artifacts -> external-tool worker.
func queueFor(kind string) string {
	switch kind {
	case kindMemory:
		return memQueueKey
	case kindArtifact:
		return toolsQueueKey
	}
	return queueKey
}

func (a *App) enqueue(ctx context.Context, sha, name, kind string, vt bool) error {
	j := job{SHA256: sha, Filename: name, Kind: kind, VT: vt}
	var md5s, sha1s sql.NullString
	_ = a.db.QueryRow(`SELECT md5, sha1 FROM samples WHERE sha256=?`, sha).Scan(&md5s, &sha1s)
	j.MD5, j.SHA1 = md5s.String, sha1s.String
	b, _ := json.Marshal(j)
	key := queueFor(kind)
	pipe := a.rdb.TxPipeline()
	pipe.Del(ctx, "log:"+sha)
	pipe.LPush(ctx, key, b)
	_, err := pipe.Exec(ctx)
	return err
}

// consumeEvents applies worker status updates to SQLite (the API is the only
// writer of the database) and tells SSE listeners when a job finishes.
func (a *App) consumeEvents(ctx context.Context) {
	for ctx.Err() == nil {
		res, err := a.rdb.BRPop(ctx, 5*time.Second, eventsKey).Result()
		if errors.Is(err, redis.Nil) {
			continue
		}
		if err != nil {
			if ctx.Err() == nil {
				a.log.Warn("events", "err", err)
				time.Sleep(time.Second)
			}
			continue
		}
		var ev workerEvent
		if json.Unmarshal([]byte(res[1]), &ev) != nil || !shaRe.MatchString(ev.SHA256) {
			continue
		}
		switch ev.Status {
		case "running":
			_, _ = a.db.Exec(`UPDATE samples SET status='running', started_at=unixepoch() WHERE sha256=?`, ev.SHA256)
		case "done":
			if ev.Summary != nil {
				_, _ = a.db.Exec(`UPDATE samples SET status='done', score=?, verdict=?, file_type=?, finished_at=unixepoch() WHERE sha256=?`,
					ev.Summary.Score, ev.Summary.Verdict, ev.Summary.FileType, ev.SHA256)
			} else {
				_, _ = a.db.Exec(`UPDATE samples SET status='done', finished_at=unixepoch() WHERE sha256=?`, ev.SHA256)
			}
		case "error":
			_, _ = a.db.Exec(`UPDATE samples SET status='error', error=?, finished_at=unixepoch() WHERE sha256=?`, ev.Error, ev.SHA256)
		default:
			continue
		}
		// Memory dumps are huge: delete them once analysed unless KEEP_DUMPS=true.
		if ev.Status == "done" && !a.cfg.KeepDumps {
			var kind string
			if a.db.QueryRow(`SELECT kind FROM samples WHERE sha256=?`, ev.SHA256).Scan(&kind) == nil && kind == kindMemory {
				if err := os.Remove(a.samplePath(ev.SHA256)); err == nil {
					a.log.Info("deleted analysed memory dump", "sha256", ev.SHA256)
				}
			}
		}
		if ev.Status != "running" {
			b, _ := json.Marshal(map[string]string{"type": "done", "status": ev.Status})
			_ = a.rdb.Publish(ctx, "chan:"+ev.SHA256, b).Err()
		}
	}
}

// requeueUnfinished re-submits jobs that were queued/running when the stack
// restarted (Redis holds no persistent state by design).
func (a *App) requeueUnfinished(ctx context.Context) {
	for i := 0; i < 30; i++ {
		if a.rdb.Ping(ctx).Err() == nil {
			break
		}
		time.Sleep(time.Second)
	}
	var queued int64
	for _, k := range []string{queueKey, memQueueKey, toolsQueueKey, idaQueueKey} {
		n, _ := a.rdb.LLen(ctx, k).Result()
		queued += n
	}
	if queued > 0 {
		return // queue survived; nothing lost
	}
	rows, err := a.db.Query(`SELECT sha256, filename, kind FROM samples WHERE status IN ('queued','running')`)
	if err != nil {
		return
	}
	type pending struct{ sha, name, kind string }
	var list []pending
	for rows.Next() {
		var p pending
		if rows.Scan(&p.sha, &p.name, &p.kind) == nil {
			list = append(list, p)
		}
	}
	rows.Close()
	for _, p := range list {
		if _, err := os.Stat(a.samplePath(p.sha)); err != nil {
			_, _ = a.db.Exec(`UPDATE samples SET status='error', error='sample file missing after restart' WHERE sha256=?`, p.sha)
			continue
		}
		_, _ = a.db.Exec(`UPDATE samples SET status='queued', started_at=NULL WHERE sha256=?`, p.sha)
		_ = a.enqueue(ctx, p.sha, p.name, p.kind, a.cfg.VTEnabled)
	}
	if len(list) > 0 {
		a.log.Info("requeued unfinished jobs", "count", len(list))
	}
}
