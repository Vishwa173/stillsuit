// Package store keeps Stillsuit's state in SQLite (guide §23.1): releases seen by the watcher, the job
// queue, sandbox runs (reused as baselines for later releases), verdicts, and feed checkpoints. Raw
// events, profiles and reports stay as files on disk; the database holds their paths.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"time"

	_ "modernc.org/sqlite" // pure Go: no cgo in the lab VM build
)

// Job states, in pipeline order (guide §23.1).
const (
	Queued   = "queued"
	Fetching = "fetching"
	Static   = "static"
	Sandbox  = "sandbox"
	Scoring  = "scoring"
	Done     = "done"
	Failed   = "failed"
	Skipped  = "skipped" // nothing to diff against (a first release) or out of scope
)

// MaxAttempts is how often a job is retried after a crash or error before it is marked failed.
const MaxAttempts = 3

const schema = `
CREATE TABLE IF NOT EXISTS releases (
  id INTEGER PRIMARY KEY,
  ecosystem TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL,
  published_at TEXT, publisher TEXT, tarball TEXT, integrity TEXT, has_prov INTEGER,
  signals TEXT,            -- triage signals seen before running anything (JSON list)
  seen_at TEXT NOT NULL,
  UNIQUE (ecosystem, name, version)
);
CREATE TABLE IF NOT EXISTS jobs (
  id INTEGER PRIMARY KEY,
  release_id INTEGER NOT NULL REFERENCES releases(id),
  priority REAL NOT NULL, state TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
  baseline TEXT,           -- the version diffed against
  not_before TEXT,         -- retry backoff
  created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT, error TEXT,
  UNIQUE (release_id)
);
CREATE INDEX IF NOT EXISTS jobs_queue ON jobs (state, priority DESC, id);
CREATE TABLE IF NOT EXISTS runs (
  id TEXT PRIMARY KEY,     -- run directory name
  ecosystem TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL,
  env TEXT NOT NULL, dir TEXT NOT NULL, exit_code INTEGER, duration_ms INTEGER, dropped INTEGER,
  created_at TEXT NOT NULL,
  tracer INTEGER NOT NULL DEFAULT 1  -- TracerVersion that recorded it
);
CREATE INDEX IF NOT EXISTS runs_version ON runs (ecosystem, name, version, env);
CREATE TABLE IF NOT EXISTS verdicts (
  job_id INTEGER PRIMARY KEY REFERENCES jobs(id),
  tier TEXT NOT NULL, score REAL NOT NULL, rules_sha TEXT NOT NULL,
  report_dir TEXT NOT NULL, hits TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
`

// DB is the state database. Safe for concurrent use.
type DB struct{ db *sql.DB }

// Open opens (creating if needed) the database at path.
func Open(path string) (*DB, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite has one writer; one connection avoids "database is locked"
	if _, err := db.Exec(schema + evalSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("schema: %w", err)
	}
	// databases from before runs.tracer: their runs were all recorded by tracer version 1
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM pragma_table_info('runs') WHERE name='tracer'`).Scan(&n); err != nil {
		db.Close()
		return nil, fmt.Errorf("schema: %w", err)
	}
	if n == 0 {
		if _, err := db.Exec(`ALTER TABLE runs ADD COLUMN tracer INTEGER NOT NULL DEFAULT 1`); err != nil {
			db.Close()
			return nil, fmt.Errorf("schema: add runs.tracer: %w", err)
		}
	}
	return &DB{db}, nil
}

// Close closes the database.
func (d *DB) Close() error { return d.db.Close() }

func now() string { return time.Now().UTC().Format(time.RFC3339) }

// Release is a row of releases.
type Release struct {
	ID          int64
	Ecosystem   string
	Name        string
	Version     string
	PublishedAt time.Time
	Publisher   string
	Tarball     string
	Integrity   string
	HasProv     bool
	Signals     string // JSON list
}

// AddRelease records a release; ok is false if it was already known (nothing changes then).
func (d *DB) AddRelease(r *Release) (id int64, ok bool, err error) {
	res, err := d.db.Exec(`INSERT INTO releases (ecosystem, name, version, published_at, publisher, tarball,
		integrity, has_prov, signals, seen_at) VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING`,
		r.Ecosystem, r.Name, r.Version, r.PublishedAt.UTC().Format(time.RFC3339), r.Publisher, r.Tarball,
		r.Integrity, r.HasProv, r.Signals, now())
	if err != nil {
		return 0, false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		err = d.db.QueryRow(`SELECT id FROM releases WHERE ecosystem=? AND name=? AND version=?`,
			r.Ecosystem, r.Name, r.Version).Scan(&id)
		return id, false, err
	}
	id, err = res.LastInsertId()
	return id, true, err
}

// Enqueue adds a job for a release (once per release); returns the job ID.
func (d *DB) Enqueue(releaseID int64, priority float64) (int64, error) {
	if _, err := d.db.Exec(`INSERT INTO jobs (release_id, priority, state, created_at) VALUES (?,?,?,?)
		ON CONFLICT (release_id) DO NOTHING`, releaseID, priority, Queued, now()); err != nil {
		return 0, err
	}
	var id int64
	err := d.db.QueryRow(`SELECT id FROM jobs WHERE release_id=?`, releaseID).Scan(&id)
	return id, err
}

// Raise sets a queued job's priority to at least p (burst detection).
func (d *DB) Raise(releaseID int64, p float64) error {
	_, err := d.db.Exec(`UPDATE jobs SET priority=max(priority, ?) WHERE release_id=? AND state=?`, p, releaseID, Queued)
	return err
}

// Job is a claimed job with its release.
type Job struct {
	ID       int64
	Priority float64
	Attempts int
	Release  Release
}

// ErrEmpty means no job is queued.
var ErrEmpty = errors.New("no queued job")

// Claim takes the highest-priority queued job and moves it to fetching.
func (d *DB) Claim(ctx context.Context) (*Job, error) {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	j := &Job{}
	var pub string
	err = tx.QueryRow(`SELECT j.id, j.priority, j.attempts, r.id, r.ecosystem, r.name, r.version,
		coalesce(r.published_at,''), coalesce(r.publisher,''), coalesce(r.tarball,''), coalesce(r.integrity,''),
		coalesce(r.has_prov,0), coalesce(r.signals,'')
		FROM jobs j JOIN releases r ON r.id = j.release_id
		WHERE j.state = ? AND coalesce(j.not_before, '') <= ? ORDER BY j.priority DESC, j.id LIMIT 1`,
		Queued, now()).Scan(
		&j.ID, &j.Priority, &j.Attempts, &j.Release.ID, &j.Release.Ecosystem, &j.Release.Name, &j.Release.Version,
		&pub, &j.Release.Publisher, &j.Release.Tarball, &j.Release.Integrity, &j.Release.HasProv, &j.Release.Signals)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrEmpty
	}
	if err != nil {
		return nil, err
	}
	j.Release.PublishedAt, _ = time.Parse(time.RFC3339, pub)
	if _, err := tx.Exec(`UPDATE jobs SET state=?, attempts=attempts+1, started_at=?, finished_at=NULL, error=NULL
		WHERE id=?`, Fetching, now(), j.ID); err != nil {
		return nil, err
	}
	j.Attempts++
	return j, tx.Commit()
}

// Start claims one given job, whatever its state unless it is mid-pipeline (`stillsuit scan`
// rescans a done or failed release). It returns the job with its release.
func (d *DB) Start(jobID int64) (*Job, error) {
	res, err := d.db.Exec(`UPDATE jobs SET state=?, attempts=attempts+1, started_at=?, finished_at=NULL, error=NULL
		WHERE id=? AND state IN (?,?,?,?)`, Fetching, now(), jobID, Queued, Done, Failed, Skipped)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, fmt.Errorf("job %d is being processed (or doesn't exist)", jobID)
	}
	j := &Job{}
	var pub string
	err = d.db.QueryRow(`SELECT j.id, j.priority, j.attempts, r.id, r.ecosystem, r.name, r.version,
		coalesce(r.published_at,''), coalesce(r.publisher,''), coalesce(r.signals,'')
		FROM jobs j JOIN releases r ON r.id = j.release_id WHERE j.id=?`, jobID).Scan(
		&j.ID, &j.Priority, &j.Attempts, &j.Release.ID, &j.Release.Ecosystem, &j.Release.Name, &j.Release.Version,
		&pub, &j.Release.Publisher, &j.Release.Signals)
	j.Release.PublishedAt, _ = time.Parse(time.RFC3339, pub)
	return j, err
}

// SetState moves a job to a pipeline state (not done/failed: use Finish/Fail).
func (d *DB) SetState(jobID int64, state string) error {
	_, err := d.db.Exec(`UPDATE jobs SET state=? WHERE id=?`, state, jobID)
	return err
}

// SetBaseline records which version a job diffs against.
func (d *DB) SetBaseline(jobID int64, version string) error {
	_, err := d.db.Exec(`UPDATE jobs SET baseline=? WHERE id=?`, version, jobID)
	return err
}

// Fail records an error. The job is queued again after a backoff (2, 4, ... minutes) unless it has
// used MaxAttempts or permanent is set.
func (d *DB) Fail(jobID int64, attempts int, permanent bool, cause error) error {
	state := Queued
	if permanent || attempts >= MaxAttempts {
		state = Failed
	}
	after := time.Now().Add(time.Duration(1<<attempts) * time.Minute).UTC().Format(time.RFC3339)
	_, err := d.db.Exec(`UPDATE jobs SET state=?, error=?, finished_at=?, not_before=? WHERE id=?`,
		state, cause.Error(), now(), after, jobID)
	return err
}

// Skip marks a job as not scannable (e.g. a first release: nothing to diff against).
func (d *DB) Skip(jobID int64, why string) error {
	_, err := d.db.Exec(`UPDATE jobs SET state=?, error=?, finished_at=? WHERE id=?`, Skipped, why, now(), jobID)
	return err
}

// Verdict is a scored job.
type Verdict struct {
	Tier, RulesSHA, ReportDir, Hits string
	Score                           float64
}

// Finish stores the verdict and marks the job done.
func (d *DB) Finish(jobID int64, v Verdict) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT OR REPLACE INTO verdicts (job_id, tier, score, rules_sha, report_dir, hits, created_at)
		VALUES (?,?,?,?,?,?,?)`, jobID, v.Tier, v.Score, v.RulesSHA, v.ReportDir, v.Hits, now()); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE jobs SET state=?, finished_at=?, error=NULL WHERE id=?`, Done, now(), jobID); err != nil {
		return err
	}
	return tx.Commit()
}

// Recover requeues jobs a crash left mid-pipeline (guide §23.1); returns how many.
func (d *DB) Recover() (int, error) {
	res, err := d.db.Exec(`UPDATE jobs SET state=CASE WHEN attempts >= ? THEN ? ELSE ? END,
		error=coalesce(error, 'interrupted') WHERE state IN (?,?,?,?)`,
		MaxAttempts, Failed, Queued, Fetching, Static, Sandbox, Scoring)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// Run is a stored sandbox run.
type Run struct {
	ID, Ecosystem, Name, Version, Env, Dir string
	Exit                                   int
	DurationMS, Dropped                    int64
	Tracer                                 int // TracerVersion; 0 in AddRun means the current one
}

// TracerVersion identifies what the tracer records. Runs are reused as baselines only when they
// were recorded by the same version: a baseline from an older tracer lacks events the new one sees,
// and the diff would blame the new release for the tracer upgrade. Bump it whenever the tracer
// starts recording something new.
//
//	1  tracepoints only (exec, openat, connect)
//	2  + BPF LSM file_open (Day 12)
const TracerVersion = 2

// AddRun records a finished sandbox run, recorded by the current TracerVersion unless r.Tracer says
// otherwise.
func (d *DB) AddRun(r Run) error {
	if r.Tracer == 0 {
		r.Tracer = TracerVersion
	}
	_, err := d.db.Exec(`INSERT OR REPLACE INTO runs (id, ecosystem, name, version, env, dir, exit_code, duration_ms,
		dropped, created_at, tracer) VALUES (?,?,?,?,?,?,?,?,?,?,?)`, r.ID, r.Ecosystem, r.Name, r.Version, r.Env, r.Dir,
		r.Exit, r.DurationMS, r.Dropped, now(), r.Tracer)
	return err
}

// Runs returns the reusable stored runs of a version in an env, newest first: complete (no dropped
// events) and recorded by the current TracerVersion.
func (d *DB) Runs(eco, name, version, env string) ([]Run, error) {
	rows, err := d.db.Query(`SELECT id, dir, coalesce(exit_code,0), coalesce(duration_ms,0), coalesce(dropped,0)
		FROM runs WHERE ecosystem=? AND name=? AND version=? AND env=? AND coalesce(dropped,0)=0 AND tracer=?
		ORDER BY created_at DESC`, eco, name, version, env, TracerVersion)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Run
	for rows.Next() {
		r := Run{Ecosystem: eco, Name: name, Version: version, Env: env}
		if err := rows.Scan(&r.ID, &r.Dir, &r.Exit, &r.DurationMS, &r.Dropped); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Get and Put read and write feed checkpoints and other small state.
func (d *DB) Get(key string) (string, error) {
	var v string
	err := d.db.QueryRow(`SELECT value FROM state WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// Put stores a state value.
func (d *DB) Put(key, value string) error {
	_, err := d.db.Exec(`INSERT INTO state (key, value) VALUES (?,?) ON CONFLICT (key) DO UPDATE SET value=excluded.value`,
		key, value)
	return err
}

// Stats summarises the queue for `stillsuit status` and the soak log.
type Stats struct {
	States   map[string]int
	Tiers    map[string]int
	Releases int
	Runs     int
	// throughput over the window
	DoneInWindow   int
	MedianScanSecs float64
}

// Stats counts jobs by state and verdicts by tier; window bounds the throughput numbers.
func (d *DB) Stats(window time.Duration) (*Stats, error) {
	s := &Stats{States: map[string]int{}, Tiers: map[string]int{}}
	for _, q := range []struct {
		sql string
		m   map[string]int
	}{{`SELECT state, count(*) FROM jobs GROUP BY state`, s.States}, {`SELECT tier, count(*) FROM verdicts GROUP BY tier`, s.Tiers}} {
		rows, err := d.db.Query(q.sql)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var k string
			var n int
			if err := rows.Scan(&k, &n); err != nil {
				rows.Close()
				return nil, err
			}
			q.m[k] = n
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	if err := d.db.QueryRow(`SELECT count(*) FROM releases`).Scan(&s.Releases); err != nil {
		return nil, err
	}
	if err := d.db.QueryRow(`SELECT count(*) FROM runs`).Scan(&s.Runs); err != nil {
		return nil, err
	}
	since := time.Now().Add(-window).UTC().Format(time.RFC3339)
	rows, err := d.db.Query(`SELECT (julianday(finished_at) - julianday(started_at)) * 86400 FROM jobs
		WHERE state=? AND finished_at >= ? AND started_at IS NOT NULL ORDER BY 1`, Done, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var secs []float64
	for rows.Next() {
		var x float64
		if err := rows.Scan(&x); err != nil {
			return nil, err
		}
		secs = append(secs, x)
	}
	s.DoneInWindow = len(secs)
	if len(secs) > 0 {
		s.MedianScanSecs = secs[len(secs)/2]
	}
	return s, rows.Err()
}

// Recent lists the latest verdicts: "tier score eco name baseline->version".
func (d *DB) Recent(n int) ([]string, error) {
	rows, err := d.db.Query(`SELECT v.tier, v.score, r.ecosystem, r.name, coalesce(j.baseline,'?'), r.version, v.created_at
		FROM verdicts v JOIN jobs j ON j.id=v.job_id JOIN releases r ON r.id=j.release_id
		ORDER BY v.created_at DESC, v.job_id DESC LIMIT ?`, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var tier, eco, name, base, ver, at string
		var score float64
		if err := rows.Scan(&tier, &score, &eco, &name, &base, &ver, &at); err != nil {
			return nil, err
		}
		out = append(out, fmt.Sprintf("%s  %-10s %5.1f  %-4s %s %s -> %s", at, tier, score, eco, name, base, ver))
	}
	return out, rows.Err()
}

// Failures lists the latest failed jobs with their errors.
func (d *DB) Failures(n int) ([]string, error) {
	rows, err := d.db.Query(`SELECT r.ecosystem, r.name, r.version, coalesce(j.error,''), j.attempts
		FROM jobs j JOIN releases r ON r.id=j.release_id WHERE j.state=? ORDER BY j.finished_at DESC LIMIT ?`, Failed, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var eco, name, ver, e string
		var a int
		if err := rows.Scan(&eco, &name, &ver, &e, &a); err != nil {
			return nil, err
		}
		out = append(out, fmt.Sprintf("%s %s@%s (%d attempts): %s", eco, name, ver, a, e))
	}
	return out, rows.Err()
}

// Throughput is the whole database's scanning rate (guide §25.2): for the eval runs and the soak.
type Throughput struct {
	Done             int
	Hours            float64 // first job started -> last job finished
	JobsPerHour      float64
	P50Secs, P95Secs float64 // per job, claim to verdict
	Runs, Dropped    int     // sandbox runs, and those that dropped events
}

// Throughput measures done jobs and recorded runs.
func (d *DB) Throughput() (*Throughput, error) {
	t := &Throughput{}
	rows, err := d.db.Query(`SELECT round((julianday(finished_at) - julianday(started_at)) * 86400, 1) FROM jobs
		WHERE state=? AND started_at IS NOT NULL ORDER BY 1`, Done)
	if err != nil {
		return nil, err
	}
	var secs []float64
	for rows.Next() {
		var x float64
		if err := rows.Scan(&x); err != nil {
			rows.Close()
			return nil, err
		}
		secs = append(secs, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	t.Done = len(secs)
	if t.Done > 0 {
		t.P50Secs = secs[(t.Done-1)/2]
		t.P95Secs = secs[min(t.Done-1, int(math.Ceil(0.95*float64(t.Done)))-1)]
		if err := d.db.QueryRow(`SELECT (julianday(max(finished_at)) - julianday(min(started_at))) * 24 FROM jobs
			WHERE state=? AND started_at IS NOT NULL`, Done).Scan(&t.Hours); err != nil {
			return nil, err
		}
		if t.Hours > 0 {
			t.JobsPerHour = float64(t.Done) / t.Hours
		}
	}
	err = d.db.QueryRow(`SELECT count(*), coalesce(sum(dropped > 0), 0) FROM runs`).Scan(&t.Runs, &t.Dropped)
	return t, err
}
