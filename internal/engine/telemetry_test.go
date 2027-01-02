package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecordAndLoadStepEstimates(t *testing.T) {
	ctx := context.Background()
	t.Setenv("RTAM_HOME", t.TempDir())
	repo := t.TempDir()

	if got := LoadStepEstimates(ctx, repo); len(got) != 0 {
		t.Fatalf("expected empty estimates on fresh repo, got %+v", got)
	}
	RecordStepTelemetry(ctx, repo, StepRecord{RunID: "r1", Stage: "verify-fast", Tier: 1, DurationMS: 1000, Tokens: 12000, OutputBytes: 400, OutputTokensEst: EstimateTokens(400), Outcome: "PASS"})
	RecordStepTelemetry(ctx, repo, StepRecord{RunID: "r2", Stage: "verify-fast", Tier: 1, DurationMS: 3000, Tokens: 18000, OutputBytes: 800, OutputTokensEst: EstimateTokens(800), Outcome: "PASS"})
	RecordStepTelemetry(ctx, repo, StepRecord{RunID: "r3", Stage: "verify-fast", Tier: 1, DurationMS: 2000, Tokens: 15000, OutputBytes: 600, OutputTokensEst: EstimateTokens(600), HumanRequired: true, Outcome: "NEEDS_APPROVAL"})
	RecordStepTelemetry(ctx, repo, StepRecord{RunID: "r1", Stage: "verify-full", Tier: 2, DurationMS: 5000, Outcome: "PASS"})

	ests := LoadStepEstimates(ctx, repo)
	if len(ests) != 2 {
		t.Fatalf("expected 2 stage estimates, got %+v", ests)
	}
	if ests[0].Stage != "verify-fast" || ests[0].Runs != 3 || ests[0].P50MS != 2000 || ests[0].P50Tokens != 15000 || ests[0].P50OutputTokensEst != 150 || !ests[0].HumanRequired {
		t.Fatalf("unexpected verify-fast estimate: %+v", ests[0])
	}
	if EstimateTokens(0) != 0 || EstimateTokens(5) != 2 {
		t.Fatalf("unexpected EstimateTokens results")
	}
	if ests[1].Stage != "verify-full" || ests[1].Runs != 1 || ests[1].P50MS != 5000 || ests[1].HumanRequired {
		t.Fatalf("unexpected verify-full estimate: %+v", ests[1])
	}

	path, err := TelemetryPath(ctx, repo)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 steps.jsonl, got %v %v", info, err)
	}
	// Corrupt JSON line and >256 KiB tail seek remain safe and keep valid recent rows.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("{bad-json\n" + strings.Repeat(" ", maxTelemetryReadBytes) + "\n"); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()
	RecordStepTelemetry(ctx, repo, StepRecord{RunID: "r4", Stage: "check-audit", Tier: 1, DurationMS: 42, Outcome: "PASS"})
	tail := LoadStepEstimates(ctx, repo)
	if len(tail) != 1 || tail[0].Stage != "check-audit" || tail[0].P50MS != 42 {
		t.Fatalf("expected tail seek to keep check-audit row, got %+v", tail)
	}
	// Symlink steps.jsonl is safely ignored.
	symRepo := t.TempDir()
	symPath, err := TelemetryPath(ctx, symRepo)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(symPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, symPath); err != nil {
		t.Fatal(err)
	}
	if got := LoadStepEstimates(ctx, symRepo); len(got) != 0 {
		t.Fatalf("expected symlink telemetry ignored, got %+v", got)
	}
	if dc := checkStateDirSandbox(ctx, repo); dc == nil || dc.Name != "state_dir" || !strings.Contains(dc.Detail, "allowlist") {
		t.Fatalf("expected doctor state_dir allowlist hint, got %+v", dc)
	}
}
