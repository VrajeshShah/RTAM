package engine

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
	"github.com/rtam-dev/rtam/internal/state"
)

func TestSurgicalDiffScopeAndRetro(t *testing.T) {
	ctx := context.Background()
	repo, eng := setupTestEngine(t, gates.GateHooks{
		RunSecretScan:     func(_ context.Context, _ string) error { return nil },
		RunFastStackGates: func(_ context.Context, _, _ string, _ *config.RepoConfig) (int, error) { return 2, nil },
	})
	cfg := &config.RepoConfig{TestPaths: []string{"**/*_test.go"}}
	im := []byte(`{"target_files":["app.go"]}`)
	entries := []state.ChangedEntry{
		{Path: "app.go", Status: "M"},
		{Path: "app_test.go", Status: "M"},
		{Path: "go.sum", Status: "M"},
		{Path: "unrelated.go", Status: "M"},
	}
	extra := FindOutOfScopeFiles(im, entries, cfg, ".")
	if !slices.Equal(extra, []string{"unrelated.go"}) {
		t.Fatalf("expected only [unrelated.go] out of scope, got %v", extra)
	}

	s, err := eng.Start(ctx, StartOptions{Slug: "retro-check", PreApproved: true, AllowDirtyBaseline: true, BaselineUnitTests: 2})
	if err != nil {
		t.Fatal(err)
	}
	writeValidImpactMap(t, s.RunDir, []map[string]any{})
	if r, err := eng.CheckArchitect(ctx, s.RunID); err != nil || r.Status != "READY" {
		t.Fatalf("CheckArchitect failed: %+v %v", r, err)
	}
	if _, err := eng.ScopeAdd(ctx, s.RunID, []string{"extra.go"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(s.RunDir, "impact-map.json"))
	if err != nil || !strings.Contains(string(raw), "extra.go") {
		t.Fatalf("expected extra.go added to impact-map.json, err=%v raw=%s", err, raw)
	}
	rep, err := BuildRetroReport(eng.Git.RepoRoot, 10)
	_ = repo
	if err != nil || rep.TotalRuns < 1 {
		t.Fatalf("expected retro report with >=1 run, got %+v err=%v", rep, err)
	}
}
