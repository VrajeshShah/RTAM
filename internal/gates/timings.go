package gates

import (
	"context"
	"sort"
	"sync"
	"time"
)

type timingCtxKey struct{}
type postQATestOnlyCtxKey struct{}
type skipPerfCtxKey struct{}

// TimingRecorder collects wall-clock durations (ms) for gates across concurrent lanes.
type TimingRecorder struct {
	mu      sync.Mutex
	timings map[string]int64
}

// NewTimingRecorder creates an empty thread-safe TimingRecorder.
func NewTimingRecorder() *TimingRecorder {
	return &TimingRecorder{timings: map[string]int64{}}
}

// WithTimingRecorder attaches a TimingRecorder to ctx.
func WithTimingRecorder(ctx context.Context, rec *TimingRecorder) context.Context {
	if rec == nil {
		return ctx
	}
	return context.WithValue(ctx, timingCtxKey{}, rec)
}

// TimingRecorderFromContext retrieves the active TimingRecorder from ctx, if any.
func TimingRecorderFromContext(ctx context.Context) *TimingRecorder {
	if ctx == nil {
		return nil
	}
	rec, _ := ctx.Value(timingCtxKey{}).(*TimingRecorder)
	return rec
}

// Record stores elapsed milliseconds for gate name. Concurrent calls are safe.
func (r *TimingRecorder) Record(name string, d time.Duration) {
	if r == nil || name == "" {
		return
	}
	ms := d.Milliseconds()
	if ms < 0 {
		ms = 0
	}
	r.mu.Lock()
	r.timings[name] = ms
	r.mu.Unlock()
}

// Snapshot returns a copy of all recorded gate timings.
func (r *TimingRecorder) Snapshot() map[string]int64 {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.timings) == 0 {
		return nil
	}
	out := make(map[string]int64, len(r.timings))
	for k, v := range r.timings {
		out[k] = v
	}
	return out
}

// RecordTiming records elapsed milliseconds on the TimingRecorder attached to ctx.
func RecordTiming(ctx context.Context, name string, start time.Time) {
	if rec := TimingRecorderFromContext(ctx); rec != nil {
		rec.Record(name, time.Since(start))
	}
}

// SortedTimingKeys returns gate names sorted descending by duration (ties broken alphabetically).
func SortedTimingKeys(timings map[string]int64) []string {
	keys := make([]string, 0, len(timings))
	for k := range timings {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if timings[keys[i]] != timings[keys[j]] {
			return timings[keys[i]] > timings[keys[j]]
		}
		return keys[i] < keys[j]
	})
	return keys
}

// WithPostQATestOnly marks ctx as a post-QA re-verification where CheckQAOwnership already proved
// only test_paths were modified since verify-fast passed.
func WithPostQATestOnly(ctx context.Context) context.Context {
	return context.WithValue(ctx, postQATestOnlyCtxKey{}, true)
}

// IsPostQATestOnly reports whether ctx represents a post-QA test-only re-verification.
func IsPostQATestOnly(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(postQATestOnlyCtxKey{}).(bool)
	return v
}

// WithSkipPerf marks ctx to skip optional performance checks (bundle budget and smoke load) for a local run.
func WithSkipPerf(ctx context.Context) context.Context {
	return context.WithValue(ctx, skipPerfCtxKey{}, true)
}

// IsSkipPerf reports whether optional performance checks are opted out for this local run.
func IsSkipPerf(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(skipPerfCtxKey{}).(bool)
	return v
}
