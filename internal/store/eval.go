package store

import (
	"database/sql"
	"errors"
)

const evalSchema = `
CREATE TABLE IF NOT EXISTS eval_items (
  item_id TEXT PRIMARY KEY,           -- H-0001, N-0001, B-0001 (eval/splits/*.tsv)
  set_name TEXT NOT NULL, split TEXT NOT NULL,
  baseline TEXT NOT NULL,             -- "" for set N
  sample TEXT NOT NULL,               -- dataset zip path for H and N
  job_id INTEGER NOT NULL UNIQUE REFERENCES jobs(id)
);
`

// EvalItem links one dataset item to its job.
type EvalItem struct {
	ID, Set, Split, Baseline, Sample string
	JobID                            int64
}

// AddEvalItem records an item and its job; adding the same item again changes nothing.
func (d *DB) AddEvalItem(it EvalItem) error {
	_, err := d.db.Exec(`INSERT INTO eval_items (item_id, set_name, split, baseline, sample, job_id)
		VALUES (?,?,?,?,?,?) ON CONFLICT (item_id) DO NOTHING`, it.ID, it.Set, it.Split, it.Baseline, it.Sample, it.JobID)
	return err
}

// EvalItemForJob returns the item a job belongs to.
func (d *DB) EvalItemForJob(jobID int64) (*EvalItem, error) {
	it := &EvalItem{JobID: jobID}
	err := d.db.QueryRow(`SELECT item_id, set_name, split, baseline, sample FROM eval_items WHERE job_id=?`, jobID).
		Scan(&it.ID, &it.Set, &it.Split, &it.Baseline, &it.Sample)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("job is not an evaluation item")
	}
	return it, err
}

// EvalRow is an item with its job state and verdict (empty tier until scored).
type EvalRow struct {
	EvalItem
	Eco, Name, Version, State, Error, Tier, ReportDir string
	Score                                             float64
}

// EvalRows lists every evaluation item with its progress.
func (d *DB) EvalRows() ([]EvalRow, error) {
	rows, err := d.db.Query(`SELECT e.item_id, e.set_name, e.split, e.baseline, e.sample, e.job_id,
		r.ecosystem, r.name, r.version, j.state, coalesce(j.error,''), coalesce(v.tier,''), coalesce(v.report_dir,''),
		coalesce(v.score,0)
		FROM eval_items e JOIN jobs j ON j.id=e.job_id JOIN releases r ON r.id=j.release_id
		LEFT JOIN verdicts v ON v.job_id=j.id ORDER BY e.item_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EvalRow
	for rows.Next() {
		var r EvalRow
		if err := rows.Scan(&r.ID, &r.Set, &r.Split, &r.Baseline, &r.Sample, &r.JobID, &r.Eco, &r.Name, &r.Version,
			&r.State, &r.Error, &r.Tier, &r.ReportDir, &r.Score); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// TestJobs returns the jobs of test-split evaluation items (empty for the live database).
func (d *DB) TestJobs() (map[int64]bool, error) {
	rows, err := d.db.Query(`SELECT job_id FROM eval_items WHERE split='test'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// Outstanding counts jobs not yet finished: queued (including those waiting out a retry backoff)
// or in a pipeline stage. A runner that drains the queue exits only when this is zero.
func (d *DB) Outstanding() (int, error) {
	var n int
	err := d.db.QueryRow(`SELECT count(*) FROM jobs WHERE state IN (?,?,?,?,?)`,
		Queued, Fetching, Static, Sandbox, Scoring).Scan(&n)
	return n, err
}
