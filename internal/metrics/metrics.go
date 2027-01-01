package metrics

import (
	"encoding/json"
	"net/http"
	"sync/atomic"
	"time"
)

// Metrics records lightweight operational counters for observability.
type Metrics struct {
	JobsCompleted      atomic.Int64
	JobsFailed         atomic.Int64
	JobsCoalesced      atomic.Int64
	JobsDeduplicated   atomic.Int64
	CacheHits          atomic.Int64
	CacheMisses        atomic.Int64
	RateLimitRemaining atomic.Int64
	LastJobDurationMs  atomic.Int64
	TotalJobDurationMs atomic.Int64
	QueueDepthFn       func() int64
}

// New creates a Metrics instance with sentinel defaults.
func New() *Metrics {
	m := &Metrics{}
	m.RateLimitRemaining.Store(-1)
	return m
}

// RecordJobDuration updates duration counters for a completed job.
func (m *Metrics) RecordJobDuration(d time.Duration) {
	if m == nil {
		return
	}
	ms := d.Milliseconds()
	m.LastJobDurationMs.Store(ms)
	m.TotalJobDurationMs.Add(ms)
}

// Snapshot is a JSON-serializable view of current metrics.
type Snapshot struct {
	JobsCompleted      int64 `json:"jobs_completed"`
	JobsFailed         int64 `json:"jobs_failed"`
	JobsCoalesced      int64 `json:"jobs_coalesced"`
	JobsDeduplicated   int64 `json:"jobs_deduplicated"`
	CacheHits          int64 `json:"cache_hits"`
	CacheMisses        int64 `json:"cache_misses"`
	RateLimitRemaining int64 `json:"rate_limit_remaining"`
	LastJobDurationMs  int64 `json:"last_job_duration_ms"`
	TotalJobDurationMs int64 `json:"total_job_duration_ms"`
	QueueDepth         int64 `json:"queue_depth"`
}

// Snapshot returns a consistent snapshot of all metric counters.
func (m *Metrics) Snapshot() Snapshot {
	depth := int64(0)
	if m.QueueDepthFn != nil {
		depth = m.QueueDepthFn()
	}
	return Snapshot{
		JobsCompleted:      m.JobsCompleted.Load(),
		JobsFailed:         m.JobsFailed.Load(),
		JobsCoalesced:      m.JobsCoalesced.Load(),
		JobsDeduplicated:   m.JobsDeduplicated.Load(),
		CacheHits:          m.CacheHits.Load(),
		CacheMisses:        m.CacheMisses.Load(),
		RateLimitRemaining: m.RateLimitRemaining.Load(),
		LastJobDurationMs:  m.LastJobDurationMs.Load(),
		TotalJobDurationMs: m.TotalJobDurationMs.Load(),
		QueueDepth:         depth,
	}
}

// ServeHTTP serves metrics as JSON.
func (m *Metrics) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(m.Snapshot())
}
