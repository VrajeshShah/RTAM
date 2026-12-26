package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/rtam-dev/rtam/internal/gates"
)

func TestParallelLaneRunnerCollectsAllErrorsAndTimings(t *testing.T) {
	rec := gates.NewTimingRecorder()
	ctx := gates.WithTimingRecorder(context.Background(), rec)
	p := &parallelLaneRunner{res: map[string]string{}}

	start := time.Now()
	p.add("lane_a", ctx, func() (string, error) {
		time.Sleep(40 * time.Millisecond)
		return "PASS", nil
	})
	p.add("lane_b", ctx, func() (string, error) {
		time.Sleep(40 * time.Millisecond)
		return "", errors.New("boom-b")
	})
	p.add("lane_c", ctx, func() (string, error) {
		time.Sleep(40 * time.Millisecond)
		return "", errors.New("boom-c")
	})
	p.wg.Wait()
	elapsed := time.Since(start)

	if elapsed >= 110*time.Millisecond {
		t.Fatalf("expected concurrent execution (<110ms for three 40ms lanes), took %v", elapsed)
	}
	if p.res["lane_a"] != "PASS" {
		t.Fatalf("expected lane_a=PASS, got %q", p.res["lane_a"])
	}
	joined := errors.Join(p.errs...).Error()
	if !strings.Contains(joined, "boom-b") || !strings.Contains(joined, "boom-c") {
		t.Fatalf("expected combined error to contain both boom-b and boom-c, got: %s", joined)
	}
	snap := rec.Snapshot()
	for _, k := range []string{"lane_a", "lane_b", "lane_c"} {
		if snap[k] < 30 {
			t.Fatalf("expected timing for %s >= 30ms, got %dms", k, snap[k])
		}
	}
}
