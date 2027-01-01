package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

// Job status values persisted in SQLite.
const (
	StatusPending   = "pending"
	StatusRunning   = "running"
	StatusDone      = "done"
	StatusFailed    = "failed"
	StatusCancelled = "cancelled"
)

// JobRecord mirrors a row in the jobs table.
type JobRecord struct {
	DeliveryID     string
	InstallationID int64
	Owner          string
	Repo           string
	PRNumber       int
	BaseSHA        string
	HeadSHA        string
	Action         string
	Status         string
	Attempts       int
}

// RunRecord mirrors a row in the runs table.
type RunRecord struct {
	InstallationID int64
	Repo           string
	PRNumber       int
	HeadSHA        string
	HighCount      int
	MediumCount    int
	LowCount       int
	DurationMs     int64
	CommentID      int64
}

// Store persists webhook jobs, installation-scoped file blobs, and analysis runs in SQLite.
type Store struct {
	db *sql.DB
}

// Open opens (or creates) the SQLite database at path and applies the schema.
func Open(ctx context.Context, path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", path, err)
	}
	// Serialize writes cleanly in a single-host SQLite deployment.
	db.SetMaxOpenConns(1)

	s := &Store{db: db}
	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) migrate(ctx context.Context) error {
	stmts := []string{
		`PRAGMA journal_mode=WAL;`,
		`PRAGMA busy_timeout=5000;`,
		`CREATE TABLE IF NOT EXISTS jobs (
			delivery_id     TEXT PRIMARY KEY,
			installation_id INTEGER NOT NULL,
			owner           TEXT NOT NULL,
			repo            TEXT NOT NULL,
			pr_number       INTEGER NOT NULL,
			base_sha        TEXT NOT NULL,
			head_sha        TEXT NOT NULL,
			action          TEXT NOT NULL,
			status          TEXT NOT NULL,
			attempts        INTEGER NOT NULL DEFAULT 0,
			last_error      TEXT NOT NULL DEFAULT '',
			created_at      INTEGER NOT NULL,
			updated_at      INTEGER NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_jobs_status_created ON jobs(status, created_at);`,
		`CREATE INDEX IF NOT EXISTS idx_jobs_pr ON jobs(installation_id, owner, repo, pr_number, status);`,
		`CREATE TABLE IF NOT EXISTS blobs (
			installation_id INTEGER NOT NULL,
			blob_sha        TEXT NOT NULL,
			content         BLOB NOT NULL,
			last_used       INTEGER NOT NULL,
			PRIMARY KEY (installation_id, blob_sha)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_blobs_last_used ON blobs(last_used);`,
		`CREATE TABLE IF NOT EXISTS runs (
			id              INTEGER PRIMARY KEY AUTOINCREMENT,
			installation_id INTEGER NOT NULL,
			repo            TEXT NOT NULL,
			pr_number       INTEGER NOT NULL,
			head_sha        TEXT NOT NULL,
			high_count      INTEGER NOT NULL,
			medium_count    INTEGER NOT NULL,
			low_count       INTEGER NOT NULL,
			duration_ms     INTEGER NOT NULL,
			comment_id      INTEGER NOT NULL DEFAULT 0,
			created_at      INTEGER NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_runs_pr ON runs(installation_id, repo, pr_number, id DESC);`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("migrate sqlite: %w", err)
		}
	}
	return nil
}

// EnqueueJob inserts a job keyed by DeliveryID. If DeliveryID already exists,
// duplicate is true and no new row is created. Any older pending jobs for the
// same PR are cancelled (coalesced) and their count is returned.
func (s *Store) EnqueueJob(ctx context.Context, j JobRecord) (duplicate bool, coalesced int64, err error) {
	now := time.Now().Unix()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, 0, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		INSERT OR IGNORE INTO jobs (
			delivery_id, installation_id, owner, repo, pr_number,
			base_sha, head_sha, action, status, attempts, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
		j.DeliveryID, j.InstallationID, j.Owner, j.Repo, j.PRNumber,
		j.BaseSHA, j.HeadSHA, j.Action, StatusPending, now, now,
	)
	if err != nil {
		return false, 0, err
	}
	inserted, err := res.RowsAffected()
	if err != nil {
		return false, 0, err
	}
	if inserted == 0 {
		return true, 0, nil
	}

	cRes, err := tx.ExecContext(ctx, `
		UPDATE jobs
		SET status = ?, updated_at = ?
		WHERE installation_id = ? AND owner = ? AND repo = ? AND pr_number = ?
		  AND status = ? AND delivery_id <> ?`,
		StatusCancelled, now,
		j.InstallationID, j.Owner, j.Repo, j.PRNumber,
		StatusPending, j.DeliveryID,
	)
	if err != nil {
		return false, 0, err
	}
	coalesced, _ = cRes.RowsAffected()

	if err := tx.Commit(); err != nil {
		return false, 0, err
	}
	return false, coalesced, nil
}

// MarkJobRunning marks a delivery as running and increments its attempt count.
func (s *Store) MarkJobRunning(ctx context.Context, deliveryID string) error {
	if deliveryID == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE jobs SET status = ?, attempts = attempts + 1, updated_at = ?
		WHERE delivery_id = ?`,
		StatusRunning, time.Now().Unix(), deliveryID,
	)
	return err
}

// MarkJobDone marks a job finished.
func (s *Store) MarkJobDone(ctx context.Context, deliveryID string) error {
	if deliveryID == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE jobs SET status = ?, updated_at = ?
		WHERE delivery_id = ?`,
		StatusDone, time.Now().Unix(), deliveryID,
	)
	return err
}

// MarkJobFailed records a failed job and its sanitized error summary.
func (s *Store) MarkJobFailed(ctx context.Context, deliveryID, errMsg string) error {
	if deliveryID == "" {
		return nil
	}
	if len(errMsg) > 512 {
		errMsg = errMsg[:512]
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE jobs SET status = ?, last_error = ?, updated_at = ?
		WHERE delivery_id = ?`,
		StatusFailed, errMsg, time.Now().Unix(), deliveryID,
	)
	return err
}

// MarkJobCancelled records a cancelled (coalesced) job.
func (s *Store) MarkJobCancelled(ctx context.Context, deliveryID string) error {
	if deliveryID == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE jobs SET status = ?, updated_at = ?
		WHERE delivery_id = ? AND status IN (?, ?)`,
		StatusCancelled, time.Now().Unix(), deliveryID, StatusPending, StatusRunning,
	)
	return err
}

// QueueDepth returns the number of pending jobs.
func (s *Store) QueueDepth(ctx context.Context) (int64, error) {
	var n int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs WHERE status = ?`, StatusPending).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// PendingJobs returns pending jobs ordered oldest-first so workers can resume after restart.
func (s *Store) PendingJobs(ctx context.Context, limit int) ([]JobRecord, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT delivery_id, installation_id, owner, repo, pr_number,
		       base_sha, head_sha, action, status, attempts
		FROM jobs
		WHERE status = ?
		ORDER BY created_at ASC
		LIMIT ?`, StatusPending, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []JobRecord
	for rows.Next() {
		var r JobRecord
		if err := rows.Scan(&r.DeliveryID, &r.InstallationID, &r.Owner, &r.Repo, &r.PRNumber,
			&r.BaseSHA, &r.HeadSHA, &r.Action, &r.Status, &r.Attempts); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetBlob retrieves an immutable blob strictly scoped to installationID.
func (s *Store) GetBlob(ctx context.Context, installationID int64, blobSHA string) ([]byte, bool, error) {
	var content []byte
	err := s.db.QueryRowContext(ctx, `
		SELECT content FROM blobs
		WHERE installation_id = ? AND blob_sha = ?`,
		installationID, blobSHA,
	).Scan(&content)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	_, _ = s.db.ExecContext(ctx, `
		UPDATE blobs SET last_used = ? WHERE installation_id = ? AND blob_sha = ?`,
		time.Now().Unix(), installationID, blobSHA,
	)
	return content, true, nil
}

// PutBlob caches an immutable blob strictly scoped to installationID.
func (s *Store) PutBlob(ctx context.Context, installationID int64, blobSHA string, content []byte) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO blobs (installation_id, blob_sha, content, last_used)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(installation_id, blob_sha) DO UPDATE SET last_used = excluded.last_used`,
		installationID, blobSHA, content, time.Now().Unix(),
	)
	return err
}

// ExpireBlobs removes cached blobs older than maxAge.
func (s *Store) ExpireBlobs(ctx context.Context, maxAge time.Duration) (int64, error) {
	cutoff := time.Now().Add(-maxAge).Unix()
	res, err := s.db.ExecContext(ctx, `DELETE FROM blobs WHERE last_used < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RecordRun inserts a completed analysis run entry.
func (s *Store) RecordRun(ctx context.Context, r RunRecord) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO runs (
			installation_id, repo, pr_number, head_sha,
			high_count, medium_count, low_count, duration_ms, comment_id, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.InstallationID, r.Repo, r.PRNumber, r.HeadSHA,
		r.HighCount, r.MediumCount, r.LowCount, r.DurationMs, r.CommentID, time.Now().Unix(),
	)
	return err
}

// DeleteInstallation purges all stored jobs, cached blobs, and runs for an uninstalled app installation.
func (s *Store) DeleteInstallation(ctx context.Context, installationID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	for _, table := range []string{"jobs", "blobs", "runs"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE installation_id = ?`, installationID); err != nil {
			return err
		}
	}
	return tx.Commit()
}
