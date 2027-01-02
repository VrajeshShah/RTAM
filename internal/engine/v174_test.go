package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/classifier"
	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
	"github.com/rtam-dev/rtam/internal/state"
)

func TestMultiFilePolicyApprovalCoversAllTamperedFiles(t *testing.T) {
	repo := t.TempDir()
	for rel, body := range map[string]string{
		"rtam.yaml":             "stack: go\n",
		".golangci.yml":         "run:\n  timeout: 1m\n",
		".claude/settings.json": "{}\n",
	} {
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	entries := []state.ChangedEntry{
		{Path: "rtam.yaml", Status: "M"},
		{Path: ".golangci.yml", Status: "M"},
		{Path: ".claude/settings.json", Status: "M"},
	}
	card := BuildPolicyApprovalRequestWithDiff(repo, "", entries, errors.New("POLICY_TAMPER_DETECTED"), nil, nil)
	if card == nil {
		t.Fatal("expected approval card")
	}
	for _, want := range []string{"rtam.yaml", ".golangci.yml", ".claude/settings.json"} {
		if !strings.Contains(card.Problem, want) {
			t.Fatalf("expected %s in card problem %q", want, card.Problem)
		}
	}
	// Approving only rtam.yaml MUST NOT match the multi-file digest.
	onlyYAML := ComputePathsDigest(repo, []string{"rtam.yaml"})
	if onlyYAML == card.Digest {
		t.Fatal("multi-file policy digest must differ from rtam.yaml-only digest")
	}
}

func TestDocsExecutableCodeNotExempt(t *testing.T) {
	cfg := &config.RepoConfig{}
	if tier := classifier.ClassifyTargetPaths("", []string{"docs/evil.py"}, 0, cfg); tier < 1 {
		t.Fatalf("expected docs/evil.py to be at least Tier 1, got %d", tier)
	}
	if tier := classifier.ClassifyTargetPaths("", []string{"docs/guide.md"}, 0, cfg); tier != 0 {
		t.Fatalf("expected docs/guide.md to stay Tier 0, got %d", tier)
	}
}

func TestIsInfraErrorRequiresTypedOrExplicitPrefix(t *testing.T) {
	if IsInfraError(errors.New("unit test assertion failed: expected 'oomkilled' or exit status 137")) {
		t.Fatal("arbitrary test output must not spoof INFRA_ERROR")
	}
	if !IsInfraError(gates.WrapInfraError(errors.New("docker run failed"))) {
		t.Fatal("typed gates.InfraError must classify as INFRA_ERROR")
	}
	if !IsInfraError(errors.New("DAST_INFRA_ERROR: daemon unreachable")) {
		t.Fatal("explicit DAST_INFRA_ERROR prefix must classify as INFRA_ERROR")
	}
}

func TestIntentHashVerificationAndTestFloorZeroFailClosed(t *testing.T) {
	ctx := context.Background()
	_, eng := setupTestEngine(t, gates.GateHooks{
		RunSecretScan:     func(_ context.Context, _ string) error { return nil },
		RunFastStackGates: func(_ context.Context, _, _ string, _ *config.RepoConfig) (int, error) { return 0, nil },
	})
	s, err := eng.Start(ctx, StartOptions{Slug: "v174-floor", PreApproved: true, AllowDirtyBaseline: true, BaselineUnitTests: 3})
	if err != nil {
		t.Fatal(err)
	}
	writeValidImpactMap(t, s.RunDir, []map[string]any{})
	if r, err := eng.CheckArchitect(ctx, s.RunID); err != nil || r.Status != "READY" {
		t.Fatalf("CheckArchitect failed: resp=%+v err=%v", r, err)
	}
	if _, err := eng.ConfirmIntent(ctx, s.RunID, "ok"); err != nil {
		t.Fatal(err)
	}
	// executedTests == 0 against baseline 3 MUST fail closed with TEST_COUNT_FLOOR_VIOLATED.
	rf, err := eng.VerifyFast(ctx, s.RunID)
	if err != nil || rf.Reason != "TEST_COUNT_FLOOR_VIOLATED" {
		t.Fatalf("expected TEST_COUNT_FLOOR_VIOLATED on 0 executed tests, got resp=%+v err=%v", rf, err)
	}
	// ScopeAddWithReason updates intent-confirmation hash cleanly.
	if _, err := eng.ScopeAddWithReason(ctx, s.RunID, []string{"extra.go"}, "needed helper"); err != nil {
		t.Fatalf("ScopeAddWithReason failed: %v", err)
	}
	// Direct tampering of impact-map.json after confirm is caught.
	imPath := filepath.Join(s.RunDir, "impact-map.json")
	raw, err := os.ReadFile(imPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(imPath, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.VerifyFast(ctx, s.RunID); err == nil || !strings.Contains(err.Error(), "INTENT_DRIFT_DETECTED") {
		t.Fatalf("expected INTENT_DRIFT_DETECTED after post-confirm edit, got %v", err)
	}
}
