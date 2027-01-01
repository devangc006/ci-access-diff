package webhook

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/devangc006/ci-access-diff/internal/metrics"
	"github.com/devangc006/ci-access-diff/internal/store"
)

// JobHandler processes a single dequeued pull request analysis job.
type JobHandler func(ctx context.Context, job Job) error

type prKey struct {
	installationID int64
	owner          string
	repo           string
	prNumber       int
}

type activeJob struct {
	deliveryID string
	cancel     context.CancelFunc
}

// QueueOption customizes Queue behavior.
type QueueOption func(*Queue)

// WithStore attaches a SQLite store for delivery deduplication, persistence, and coalescing.
func WithStore(s *store.Store) QueueOption {
	return func(q *Queue) { q.store = s }
}

// WithMetrics attaches operational metrics counters.
func WithMetrics(m *metrics.Metrics) QueueOption {
	return func(q *Queue) { q.metrics = m }
}

// WithPerInstallLimit caps concurrent jobs running for a single GitHub App installation.
func WithPerInstallLimit(limit int) QueueOption {
	return func(q *Queue) {
		if limit > 0 {
			q.perInstallLimit = limit
		}
	}
}

// WithJobTimeout sets a maximum execution duration per job.
func WithJobTimeout(timeout time.Duration) QueueOption {
	return func(q *Queue) {
		if timeout > 0 {
			q.jobTimeout = timeout
		}
	}
}

// Queue is a bounded worker queue with optional SQLite persistence, delivery
// deduplication, per-PR coalescing, per-installation fairness limits, and panic recovery.
type Queue struct {
	ch              chan Job
	handler         JobHandler
	logger          *slog.Logger
	store           *store.Store
	metrics         *metrics.Metrics
	perInstallLimit int
	jobTimeout      time.Duration

	mu        sync.Mutex
	active    map[prKey]activeJob
	installSm map[int64]chan struct{}

	wg sync.WaitGroup
}

// NewQueue creates a bounded Queue with buffer capacity size.
func NewQueue(size int, handler JobHandler, logger *slog.Logger, opts ...QueueOption) *Queue {
	if size <= 0 {
		size = 64
	}
	if logger == nil {
		logger = slog.Default()
	}
	q := &Queue{
		ch:              make(chan Job, size),
		handler:         handler,
		logger:          logger,
		perInstallLimit: 2,
		jobTimeout:      60 * time.Second,
		active:          make(map[prKey]activeJob),
		installSm:       make(map[int64]chan struct{}),
	}
	for _, opt := range opts {
		opt(q)
	}
	if q.metrics != nil {
		q.metrics.QueueDepthFn = q.Depth
	}
	return q
}

// Depth returns the current in-memory queue depth.
func (q *Queue) Depth() int64 {
	return int64(len(q.ch))
}

// Enqueue persists (when a store is configured), deduplicates by delivery ID,
// cancels any older in-flight job for the same PR, and enqueues the job.
func (q *Queue) Enqueue(job Job) bool {
	if q.store != nil && job.DeliveryID != "" {
		dup, coalesced, err := q.store.EnqueueJob(context.Background(), store.JobRecord{
			DeliveryID:     job.DeliveryID,
			InstallationID: job.InstallationID,
			Owner:          job.Owner,
			Repo:           job.Repo,
			PRNumber:       job.PRNumber,
			BaseSHA:        job.BaseSHA,
			HeadSHA:        job.HeadSHA,
			Action:         job.Action,
		})
		if err != nil {
			q.logger.Error("failed persisting webhook job", "delivery_id", job.DeliveryID, "err", err)
			return false
		}
		if dup {
			if q.metrics != nil {
				q.metrics.JobsDeduplicated.Add(1)
			}
			q.logger.Info("ignored duplicate delivery", "delivery_id", job.DeliveryID)
			return true
		}
		if coalesced > 0 && q.metrics != nil {
			q.metrics.JobsCoalesced.Add(coalesced)
		}
	}

	return q.push(job)
}

// EnqueueExisting submits an already-persisted job directly to the worker pool
// (used when resuming pending jobs from SQLite on restart).
func (q *Queue) EnqueueExisting(job Job) bool {
	return q.push(job)
}

func (q *Queue) push(job Job) bool {
	// Cancel any currently running older job for the same PR.
	q.cancelInFlight(job)

	select {
	case q.ch <- job:
		return true
	default:
		if q.store != nil && job.DeliveryID != "" {
			_ = q.store.MarkJobFailed(context.Background(), job.DeliveryID, "queue full")
		}
		return false
	}
}

// Start launches worker goroutines that process jobs until ctx is cancelled.
func (q *Queue) Start(ctx context.Context, workers int) {
	if workers <= 0 {
		workers = 1
	}
	for i := 0; i < workers; i++ {
		q.wg.Add(1)
		go q.worker(ctx, i)
	}
}

// Wait blocks until all worker goroutines have exited.
func (q *Queue) Wait() {
	q.wg.Wait()
}

func (q *Queue) worker(ctx context.Context, workerID int) {
	defer q.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-q.ch:
			q.processOne(ctx, workerID, job)
		}
	}
}

func (q *Queue) processOne(parentCtx context.Context, workerID int, job Job) {
	sem := q.installSemaphore(job.InstallationID)
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-parentCtx.Done():
		return
	}

	jobCtx, cancel := context.WithTimeout(parentCtx, q.jobTimeout)
	key := prKey{job.InstallationID, job.Owner, job.Repo, job.PRNumber}
	q.mu.Lock()
	if prev, ok := q.active[key]; ok {
		prev.cancel()
	}
	q.active[key] = activeJob{deliveryID: job.DeliveryID, cancel: cancel}
	q.mu.Unlock()
	defer func() {
		cancel()
		q.mu.Lock()
		if cur, ok := q.active[key]; ok && cur.deliveryID == job.DeliveryID {
			delete(q.active, key)
		}
		q.mu.Unlock()
	}()

	if q.store != nil {
		_ = q.store.MarkJobRunning(context.Background(), job.DeliveryID)
	}

	start := time.Now()
	err := q.runSafely(jobCtx, job)
	duration := time.Since(start)
	if q.metrics != nil {
		q.metrics.RecordJobDuration(duration)
	}

	switch {
	case err == nil:
		if q.store != nil {
			_ = q.store.MarkJobDone(context.Background(), job.DeliveryID)
		}
		if q.metrics != nil {
			q.metrics.JobsCompleted.Add(1)
		}
		q.logger.Info("completed webhook job",
			"worker", workerID,
			"delivery_id", job.DeliveryID,
			"repo", job.Owner+"/"+job.Repo,
			"pr", job.PRNumber,
			"duration_ms", duration.Milliseconds(),
		)
	case jobCtx.Err() == context.Canceled && parentCtx.Err() == nil:
		if q.store != nil {
			_ = q.store.MarkJobCancelled(context.Background(), job.DeliveryID)
		}
		if q.metrics != nil {
			q.metrics.JobsCoalesced.Add(1)
		}
		q.logger.Info("cancelled superseded webhook job",
			"worker", workerID,
			"delivery_id", job.DeliveryID,
			"repo", job.Owner+"/"+job.Repo,
			"pr", job.PRNumber,
		)
	default:
		if q.store != nil {
			_ = q.store.MarkJobFailed(context.Background(), job.DeliveryID, err.Error())
		}
		if q.metrics != nil {
			q.metrics.JobsFailed.Add(1)
		}
		q.logger.Error("failed processing webhook job",
			"worker", workerID,
			"delivery_id", job.DeliveryID,
			"repo", job.Owner+"/"+job.Repo,
			"pr", job.PRNumber,
			"duration_ms", duration.Milliseconds(),
			"err", err,
		)
	}
}

func (q *Queue) runSafely(ctx context.Context, job Job) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("worker panic recovered: %v", r)
		}
	}()
	return q.handler(ctx, job)
}

func (q *Queue) cancelInFlight(job Job) {
	key := prKey{job.InstallationID, job.Owner, job.Repo, job.PRNumber}
	q.mu.Lock()
	if prev, ok := q.active[key]; ok {
		prev.cancel()
		if q.metrics != nil {
			q.metrics.JobsCoalesced.Add(1)
		}
	}
	q.mu.Unlock()
}

func (q *Queue) installSemaphore(installationID int64) chan struct{} {
	q.mu.Lock()
	defer q.mu.Unlock()
	if sem, ok := q.installSm[installationID]; ok {
		return sem
	}
	sem := make(chan struct{}, q.perInstallLimit)
	q.installSm[installationID] = sem
	return sem
}
