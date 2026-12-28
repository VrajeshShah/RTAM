package engine

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
	"github.com/rtam-dev/rtam/internal/state"
)

func TestFullGateCachePreservesFastAndSkipsPassedLanes(t *testing.T) {
	ctx := context.Background()
	calls := 0
	var eng *Engine
	_, eng = setupTestEngine(t, gates.GateHooks{
		RunSecretScan:     func(_ context.Context, _ string) error { return nil },
		RunFastStackGates: func(_ context.Context, _, _ string, _ *config.RepoConfig) (int, error) { return 2, nil },
		RunFullStackGates: func(fgCtx context.Context, _, _ string, _ int, _ *config.RepoConfig) (map[string]string, error) {
			calls++
			cache := gates.FullGateCacheFromContext(fgCtx)
			if cache == nil {
				t.Fatal("expected FullGateCacheRecorder on non-CI context")
			}
			if _, ok := cache.Get("dast"); !ok {
				cache.Set("dast", "PASS")
			}
			if calls == 1 {
				return nil, errors.New("contracts: transient fail")
			}
			// Second run MUST see cached dast=PASS on the identical tree_hash.
			if got, ok := cache.Get("dast"); !ok || got != "PASS" {
				t.Fatalf("expected cached dast=PASS on retry, got %q ok=%v", got, ok)
			}
			return map[string]string{"dast": "PASS", "contracts": "PASS"}, nil
		},
	})
	s, err := eng.Start(ctx, StartOptions{Slug: "cache-test", PreApproved: true, AllowDirtyBaseline: true, BaselineUnitTests: 2})
	if err != nil {
		t.Fatal(err)
	}
	writeValidImpactMap(t, s.RunDir, []map[string]any{})
	if r, err := eng.CheckArchitect(ctx, s.RunID); err != nil || r.Status != "READY" {
		t.Fatalf("CheckArchitect failed: resp=%+v err=%v", r, err)
	}
	if _, err := eng.VerifyFast(ctx, s.RunID); err != nil {
		t.Fatal(err)
	}
	r1, err := eng.VerifyFull(ctx, s.RunID, nil)
	if err != nil || r1.OK {
		t.Fatalf("expected first VerifyFull failure, got resp=%+v err=%v", r1, err)
	}

	// verify_fast must remain GREEN when zero files changed on disk!
	store, _ := state.OpenExistingRunStore(eng.Git.RepoRoot, s.RunID)
	st, _, _ := store.LoadOrRecover()
	if st.VerifyFast != "GREEN" {
		t.Fatalf("expected verify_fast to stay GREEN on unchanged tree, got %s", st.VerifyFast)
	}
	if st.FullGateCache == nil || st.FullGateCache.Passed["dast"] != "PASS" {
		t.Fatalf("expected persisted full_gate_cache with dast=PASS, got %+v", st.FullGateCache)
	}

	// Re-running VerifyFull without touching files passes using cached dast.
	r2, err := eng.VerifyFull(ctx, s.RunID, nil)
	if err != nil || !r2.OK {
		t.Fatalf("expected second VerifyFull PASS with cache, got resp=%+v err=%v", r2, err)
	}
}

func TestVerifyFullCodeChangeAfterFailureRequiresFast(t *testing.T) {
	ctx := context.Background()
	repo, eng := setupTestEngine(t, gates.GateHooks{
		RunSecretScan:     func(_ context.Context, _ string) error { return nil },
		RunFastStackGates: func(_ context.Context, _, _ string, _ *config.RepoConfig) (int, error) { return 2, nil },
		RunFullStackGates: func(_ context.Context, _, _ string, _ int, _ *config.RepoConfig) (map[string]string, error) {
			return nil, errors.New("integration: failed assertion")
		},
	})
	s, _ := eng.Start(ctx, StartOptions{Slug: "stale-after-edit", PreApproved: true, AllowDirtyBaseline: true, BaselineUnitTests: 2})
	writeValidImpactMap(t, s.RunDir, []map[string]any{})
	_, _ = eng.CheckArchitect(ctx, s.RunID)
	_, _ = eng.VerifyFast(ctx, s.RunID)
	_, _ = eng.VerifyFull(ctx, s.RunID, nil)

	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package main\nfunc edited() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.VerifyFull(ctx, s.RunID, nil); err == nil || !strings.Contains(err.Error(), "FAST_GATE_STALE") {
		t.Fatalf("expected FAST_GATE_STALE after code edit, got %v", err)
	}
}

func TestResumeRunGuardsAndAutoResumeOnce(t *testing.T) {
	ctx := context.Background()
	_, eng := setupTestEngine(t, gates.GateHooks{
		RunSecretScan:     func(_ context.Context, _ string) error { return nil },
		RunFastStackGates: func(_ context.Context, _, _ string, _ *config.RepoConfig) (int, error) { return 2, nil },
		RunFullStackGates: func(_ context.Context, _, _ string, _ int, _ *config.RepoConfig) (map[string]string, error) {
			return nil, errors.New("contracts: blocked")
		},
	})
	s, _ := eng.Start(ctx, StartOptions{Slug: "resume-test", PreApproved: true, AllowDirtyBaseline: true, BaselineUnitTests: 2})
	writeValidImpactMap(t, s.RunDir, []map[string]any{})
	_, _ = eng.CheckArchitect(ctx, s.RunID)
	_, _ = eng.VerifyFast(ctx, s.RunID)
	for i := 0; i < 3; i++ {
		_, _ = eng.VerifyFull(ctx, s.RunID, nil)
	}

	// Non-TTY resume with no config/waiver change is rejected.
	if _, err := eng.ResumeRun(ctx, s.RunID, "", "agent", false); err == nil || !strings.Contains(err.Error(), "RESUME_REQUIRES_CHANGE") {
		t.Fatalf("expected RESUME_REQUIRES_CHANGE, got %v", err)
	}

	// After config changes, autonomous non-TTY resume succeeds once.
	eng.Loaded.Config.Contracts.BreakingPolicy = "approve"
	r, err := eng.ResumeRun(ctx, s.RunID, "", "agent", false)
	if err != nil || !r.OK || r.Status != "RUNNING" {
		t.Fatalf("expected auto-resume success, got resp=%+v err=%v", r, err)
	}

	// Re-escalate and verify 2nd auto-resume is blocked, while TTY override succeeds.
	for i := 0; i < 3; i++ {
		_, _ = eng.VerifyFull(ctx, s.RunID, nil)
	}
	eng.Loaded.Config.Contracts.BreakingPolicy = "deny"
	if _, err := eng.ResumeRun(ctx, s.RunID, "", "agent", false); err == nil || !strings.Contains(err.Error(), "AUTO_RESUME_EXHAUSTED") {
		t.Fatalf("expected AUTO_RESUME_EXHAUSTED, got %v", err)
	}
	if _, err := eng.ResumeRun(ctx, s.RunID, "human reviewed policy", "dev", true); err != nil {
		t.Fatalf("expected TTY resume success, got %v", err)
	}

	// Security/tamper escalations can NEVER be resumed even via TTY.
	store, _ := state.OpenExistingRunStore(eng.Git.RepoRoot, s.RunID)
	_, _ = store.AppendEvent("STATE_PATCH", map[string]any{"status": "ESCALATED", "escalation_reason": "ANTI_CHEAT_SUPPRESSION_TOKEN"})
	if _, err := eng.ResumeRun(ctx, s.RunID, "override", "dev", true); err == nil || !strings.Contains(err.Error(), "RESUME_DENIED_SECURITY") {
		t.Fatalf("expected RESUME_DENIED_SECURITY, got %v", err)
	}
}

func TestDoctorConfigResolutionShadowWarning(t *testing.T) {
	t.Setenv("RTAM_HOME", t.TempDir())
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "rtam.yaml"), []byte("stack: go\nservice:\n  type: cli\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	persPath, err := config.PersonalConfigPath(repo)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(persPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(persPath, []byte("stack: python\nservice:\n  type: http-api\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	checks := checkConfigResolution(repo)
	if len(checks) != 2 || checks[0].Status != "OK" || checks[1].Name != "config_shadow" || checks[1].Status != "WARN" {
		t.Fatalf("expected active=team OK + config_shadow WARN, got %+v", checks)
	}
	if !strings.Contains(checks[1].Detail, "conflicting") || !strings.Contains(checks[1].Detail, "python") {
		t.Fatalf("expected conflicting stack detail, got %q", checks[1].Detail)
	}
}

func TestProgressWriterStreamsStderrLines(t *testing.T) {
	var buf bytes.Buffer
	ctx := gates.WithProgressWriter(context.Background(), &buf)
	gates.ProgressStart(ctx, "dast_boot")
	gates.RecordTiming(ctx, "dast_boot", time.Now().Add(-200*time.Millisecond))
	out := buf.String()
	if !strings.Contains(out, "dast_boot running...") || !strings.Contains(out, "dast_boot done (") {
		t.Fatalf("expected live progress lines, got %q", out)
	}
}
