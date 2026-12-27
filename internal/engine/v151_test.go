package engine

import (
	"context"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
	"github.com/rtam-dev/rtam/internal/state"
)

func TestV151ContextDigestWikiSuggestionAndRetroTimings(t *testing.T) {
	ctx := context.Background()
	_, eng := setupTestEngine(t, gates.GateHooks{
		RunSecretScan:     func(_ context.Context, _ string) error { return nil },
		RunFastStackGates: func(_ context.Context, _, _ string, _ *config.RepoConfig) (int, error) { return 2, nil },
	})
	if _, err := AddWikiEntry(ctx, eng.Git.RepoRoot, "quirk", "SQLite note", "Use table rebuilds.", nil); err != nil {
		t.Fatal(err)
	}

	s, err := eng.Start(ctx, StartOptions{Slug: "ctx-demo", PreApproved: true, AllowDirtyBaseline: true, BaselineUnitTests: 2})
	if err != nil {
		t.Fatal(err)
	}
	writeValidImpactMap(t, s.RunDir, []map[string]any{})
	if r, err := eng.CheckArchitect(ctx, s.RunID); err != nil || r.Status != "READY" {
		t.Fatalf("CheckArchitect failed: %+v %v", r, err)
	}
	if _, err := eng.VerifyFast(ctx, s.RunID); err != nil {
		t.Fatal(err)
	}

	dig, err := BuildRunContext(ctx, eng.Git.RepoRoot, s.RunID)
	if err != nil {
		t.Fatal(err)
	}
	if dig.RunID != s.RunID || dig.CriteriaCount < 3 || !strings.Contains(dig.WikiIndex, "SQLite note") {
		t.Fatalf("unexpected context digest: %+v", dig)
	}

	// Trivial clean run yields empty wiki suggestion.
	if got := buildWikiSuggestion(&state.RunState{Slug: "clean"}); got != "" {
		t.Fatalf("expected empty wiki suggestion for trivial run, got %q", got)
	}
	// Run with blocker or waiver yields ready-to-save wiki suggestion.
	if got := buildWikiSuggestion(&state.RunState{
		Slug:             "auth-fix",
		AcceptedFindings: []state.FingerprintedFinding{{Fingerprint: "abc"}},
	}); !strings.Contains(got, "rtam run wiki add") || !strings.Contains(got, "1 audit blocker") {
		t.Fatalf("expected wiki suggestion for caught blocker, got %q", got)
	}

	// Retro computes slowest gate p50/max from persisted GateTimingsMS.
	rep, err := BuildRetroReport(eng.Git.RepoRoot, 10)
	if err != nil || rep.TotalRuns < 1 {
		t.Fatalf("unexpected retro report: %+v err=%v", rep, err)
	}
	stats := topSlowestGates(map[string][]int64{"zap": {12000, 18000, 15000}, "gitleaks": {500, 700}}, 5)
	if len(stats) != 2 || stats[0].Gate != "zap" || stats[0].P50MS != 15000 || stats[0].MaxMS != 18000 {
		t.Fatalf("unexpected slowest gate stats: %+v", stats)
	}
}
