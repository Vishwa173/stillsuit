package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// VerdictRow is one scored job for the dashboard's feed.
type VerdictRow struct {
	JobID                                    int64
	Eco, Name, Baseline, Version, Tier, Hits string
	Signals                                  string
	Score                                    float64
	At                                       time.Time
}

// Verdicts lists the latest verdicts, newest first; tier "" means all tiers.
func (d *DB) Verdicts(tier string, limit int) ([]VerdictRow, error) {
	q := `SELECT v.job_id, r.ecosystem, r.name, coalesce(j.baseline,''), r.version, v.tier, v.hits,
		coalesce(r.signals,''), v.score, v.created_at
		FROM verdicts v JOIN jobs j ON j.id=v.job_id JOIN releases r ON r.id=j.release_id`
	args := []any{}
	if tier != "" {
		q += ` WHERE v.tier=?`
		args = append(args, tier)
	}
	q += ` ORDER BY v.created_at DESC, v.job_id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VerdictRow
	for rows.Next() {
		var v VerdictRow
		var at string
		if err := rows.Scan(&v.JobID, &v.Eco, &v.Name, &v.Baseline, &v.Version, &v.Tier, &v.Hits, &v.Signals,
			&v.Score, &at); err != nil {
			return nil, err
		}
		v.At, _ = time.Parse(time.RFC3339, at)
		out = append(out, v)
	}
	return out, rows.Err()
}

// JobInfo is everything the release page shows about one job.
type JobInfo struct {
	ID                                       int64
	Eco, Name, Version, Baseline, State, Err string
	Signals                                  string
	Priority                                 float64
	Attempts                                 int
	Created, Started, Finished               time.Time
	Verdict                                  *Verdict // nil until scored
}

// ErrNoJob means the job ID doesn't exist.
var ErrNoJob = errors.New("no such job")

// Job loads one job with its release and verdict.
func (d *DB) Job(id int64) (*JobInfo, error) {
	j := &JobInfo{ID: id}
	var created, started, finished string
	var tier, sha, dir, hits sql.NullString
	var score sql.NullFloat64
	err := d.db.QueryRow(`SELECT r.ecosystem, r.name, r.version, coalesce(j.baseline,''), j.state, coalesce(j.error,''),
		coalesce(r.signals,''), j.priority, j.attempts, j.created_at, coalesce(j.started_at,''), coalesce(j.finished_at,''),
		v.tier, v.score, v.rules_sha, v.report_dir, v.hits
		FROM jobs j JOIN releases r ON r.id=j.release_id LEFT JOIN verdicts v ON v.job_id=j.id WHERE j.id=?`, id).Scan(
		&j.Eco, &j.Name, &j.Version, &j.Baseline, &j.State, &j.Err, &j.Signals, &j.Priority, &j.Attempts,
		&created, &started, &finished, &tier, &score, &sha, &dir, &hits)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoJob
	}
	if err != nil {
		return nil, err
	}
	j.Created, _ = time.Parse(time.RFC3339, created)
	j.Started, _ = time.Parse(time.RFC3339, started)
	j.Finished, _ = time.Parse(time.RFC3339, finished)
	if tier.Valid {
		j.Verdict = &Verdict{Tier: tier.String, Score: score.Float64, RulesSHA: sha.String, ReportDir: dir.String,
			Hits: hits.String}
	}
	return j, nil
}

// ActiveJob is a job in the queue or being processed.
type ActiveJob struct {
	JobID                     int64
	Eco, Name, Version, State string
	Priority                  float64
	Since                     time.Time // started (in progress) or created (queued)
}

// Active lists jobs being processed, then the top of the queue (at most limit queued ones).
func (d *DB) Active(limit int) ([]ActiveJob, error) {
	rows, err := d.db.Query(`SELECT j.id, r.ecosystem, r.name, r.version, j.state, j.priority,
		CASE WHEN j.state=? THEN j.created_at ELSE coalesce(j.started_at, j.created_at) END
		FROM jobs j JOIN releases r ON r.id=j.release_id WHERE j.state IN (?,?,?,?,?)
		ORDER BY j.state=?, j.priority DESC, j.id LIMIT ?`,
		Queued, Queued, Fetching, Static, Sandbox, Scoring, Queued, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ActiveJob
	for rows.Next() {
		var a ActiveJob
		var at string
		if err := rows.Scan(&a.JobID, &a.Eco, &a.Name, &a.Version, &a.State, &a.Priority, &at); err != nil {
			return nil, err
		}
		a.Since, _ = time.Parse(time.RFC3339, at)
		out = append(out, a)
	}
	return out, rows.Err()
}

// RunDirs maps run IDs to their directories.
func (d *DB) RunDirs(ids []string) (map[string]string, error) {
	out := map[string]string{}
	if len(ids) == 0 {
		return out, nil
	}
	q := `SELECT id, dir FROM runs WHERE id IN (?` + strings.Repeat(",?", len(ids)-1) + `)`
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, dir string
		if err := rows.Scan(&id, &dir); err != nil {
			return nil, err
		}
		out[id] = dir
	}
	return out, rows.Err()
}

// HourCount is the number of jobs finished in one hour.
type HourCount struct {
	Hour  time.Time
	Count int
}

// Hourly counts finished jobs (done) per hour over the last n hours, oldest first, zero-filled.
func (d *DB) Hourly(n int) ([]HourCount, error) {
	end := time.Now().UTC().Truncate(time.Hour)
	start := end.Add(-time.Duration(n-1) * time.Hour)
	rows, err := d.db.Query(`SELECT substr(finished_at, 1, 13), count(*) FROM jobs
		WHERE state=? AND finished_at >= ? GROUP BY 1`, Done, start.Format(time.RFC3339))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	got := map[string]int{}
	for rows.Next() {
		var h string
		var c int
		if err := rows.Scan(&h, &c); err != nil {
			return nil, err
		}
		got[h] = c
	}
	out := make([]HourCount, n)
	for i := range out {
		h := start.Add(time.Duration(i) * time.Hour)
		out[i] = HourCount{h, got[h.Format("2006-01-02T15")]}
	}
	return out, rows.Err()
}

// RunHealth counts runs and those with dropped events (or no drop count from the tracer).
func (d *DB) RunHealth() (total, dropped int, err error) {
	err = d.db.QueryRow(`SELECT count(*), coalesce(sum(CASE WHEN coalesce(dropped,0) != 0 THEN 1 ELSE 0 END),0)
		FROM runs`).Scan(&total, &dropped)
	if err != nil {
		return 0, 0, fmt.Errorf("run health: %w", err)
	}
	return total, dropped, nil
}
