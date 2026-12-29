package gates

import (
	"context"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"
)

type timingCtxKey struct{}
type postQATestOnlyCtxKey struct{}
type skipPerfCtxKey struct{}
type progressWriterCtxKey struct{}
type unitCountOnlyCtxKey struct{}

// WithUnitCountOnly marks ctx for Stage 0 baseline counting so only unit tests execute
// (skipping lint, static analysis, OpenGrep, JSCPD, Lizard, and diff coverage).
func WithUnitCountOnly(ctx context.Context) context.Context {
	return context.WithValue(ctx, unitCountOnlyCtxKey{}, true)
}

// IsUnitCountOnly reports whether ctx requests unit-test-only execution.
func IsUnitCountOnly(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(unitCountOnlyCtxKey{}).(bool)
	return v
}

type progressSink struct {
	mu sync.Mutex
	w  io.Writer
}

// WithProgressWriter attaches a synchronized stderr-safe writer for live gate progress lines.
func WithProgressWriter(ctx context.Context, w io.Writer) context.Context {
	if w == nil {
		return ctx
	}
	return context.WithValue(ctx, progressWriterCtxKey{}, &progressSink{w: w})
}

// EmitProgress writes one timestamped progress line if a progress writer is attached to ctx.
func EmitProgress(ctx context.Context, msg string) {
	if ctx == nil || msg == "" {
		return
	}
	sink, _ := ctx.Value(progressWriterCtxKey{}).(*progressSink)
	if sink == nil || sink.w == nil {
		return
	}
	line := fmt.Sprintf("[%s] [rtam] %s\n", time.Now().Format("15:04:05"), msg)
	sink.mu.Lock()
	_, _ = io.WriteString(sink.w, line)
	sink.mu.Unlock()
}

// ProgressStart emits "<name> running..." when a progress writer is attached.
func ProgressStart(ctx context.Context, name string) {
	EmitProgress(ctx, name+" running...")
}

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

// RecordTiming records elapsed milliseconds on the TimingRecorder attached to ctx
// and emits a live completion line when a progress writer is attached.
func RecordTiming(ctx context.Context, name string, start time.Time) {
	d := time.Since(start)
	if rec := TimingRecorderFromContext(ctx); rec != nil {
		rec.Record(name, d)
	}
	EmitProgress(ctx, fmt.Sprintf("%s done (%s)", name, d.Round(100*time.Millisecond)))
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
