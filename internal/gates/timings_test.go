package gates

import (
	"context"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"
)

func TestTimingRecorderConcurrentAndSorted(t *testing.T) {
	rec := NewTimingRecorder()
	ctx := WithTimingRecorder(context.Background(), rec)

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			rec.Record(fmt.Sprintf("lane_%02d", n), time.Duration(n)*time.Millisecond)
		}(i)
	}
	wg.Wait()
	RecordTiming(ctx, "ctx_lane", time.Now().Add(-25*time.Millisecond))

	snap := rec.Snapshot()
	if len(snap) != 21 {
		t.Fatalf("expected 21 recorded timings, got %d", len(snap))
	}
	if snap["ctx_lane"] < 20 {
		t.Fatalf("expected ctx_lane >= 20ms, got %dms", snap["ctx_lane"])
	}
	keys := SortedTimingKeys(map[string]int64{"b": 100, "a": 100, "c": 500, "d": 5})
	want := []string{"c", "a", "b", "d"}
	if !reflect.DeepEqual(keys, want) {
		t.Fatalf("SortedTimingKeys = %v, want %v", keys, want)
	}
}

func TestTimingRecorderNilSafeAndPostQAFlag(t *testing.T) {
	var nilRec *TimingRecorder
	nilRec.Record("x", time.Second)
	if nilRec.Snapshot() != nil {
		t.Fatal("expected nil snapshot on nil recorder")
	}
	RecordTiming(context.Background(), "noop", time.Now())

	if IsPostQATestOnly(context.Background()) {
		t.Fatal("expected default context not to be marked post-QA test-only")
	}
	if !IsPostQATestOnly(WithPostQATestOnly(context.Background())) {
		t.Fatal("expected WithPostQATestOnly context to report true")
	}
	var nilCtx context.Context
	if IsSkipPerf(context.Background()) || IsSkipPerf(nilCtx) {
		t.Fatal("expected default/nil context not to skip perf")
	}
	if !IsSkipPerf(WithSkipPerf(context.Background())) {
		t.Fatal("expected WithSkipPerf context to report true")
	}
	if WithTimingRecorder(context.Background(), nil) == nil {
		t.Fatal("expected non-nil context when recorder is nil")
	}
	if TimingRecorderFromContext(nilCtx) != nil {
		t.Fatal("expected nil recorder for nil context")
	}
}
