package main

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	queueKey  = "triage:queue"  // API -> worker jobs
	eventsKey = "triage:events" // worker -> API status changes
)

type job struct {
	SHA256   string `json:"sha256"`
	Filename string `json:"filename"`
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

func (a *App) enqueue(ctx context.Context, sha, name string, vt bool) error {
	b, _ := json.Marshal(job{SHA256: sha, Filename: name, VT: vt})
	pipe := a.rdb.TxPipeline()
	pipe.Del(ctx, "log:"+sha)
	pipe.LPush(ctx, queueKey, b)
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
	if n, _ := a.rdb.LLen(ctx, queueKey).Result(); n > 0 {
		return // queue survived; nothing lost
	}
	rows, err := a.db.Query(`SELECT sha256, filename FROM samples WHERE status IN ('queued','running')`)
	if err != nil {
		return
	}
	type pending struct{ sha, name string }
	var list []pending
	for rows.Next() {
		var p pending
		if rows.Scan(&p.sha, &p.name) == nil {
			list = append(list, p)
		}
	}
	rows.Close()
	for _, p := range list {
		_, _ = a.db.Exec(`UPDATE samples SET status='queued', started_at=NULL WHERE sha256=?`, p.sha)
		_ = a.enqueue(ctx, p.sha, p.name, a.cfg.VTEnabled)
	}
	if len(list) > 0 {
		a.log.Info("requeued unfinished jobs", "count", len(list))
	}
}
