package engine

import (
	"context"
	"errors"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
	"github.com/rtam-dev/rtam/internal/state"
)

func TestIsInfraErrorClassification(t *testing.T) {
	infraErrs := []error{
		errors.New("DAST_INFRA_ERROR (schemathesis): exit=137 oom_killed=true"),
		gates.WrapInfraError(errors.New("create internal network rtam-net-abc: exit status 1\nError response from daemon: network with name rtam-net-abc already exists")),
		gates.WrapInfraError(errors.New("dast dockerfile run failed: exit status 125\nError response from daemon: network rtam-net-abc not found")),
		errors.New("CONTAINER_RUNTIME_UNAVAILABLE: docker not running"),
		errors.New("MISSING_TOOL (container runtime): docker not found"),
	}
	for _, err := range infraErrs {
		if !IsInfraError(err) {
			t.Fatalf("expected IsInfraError=true for %q", err.Error())
		}
	}
	if IsInfraError(errors.New("DAST_SCHEMATHESIS_FAIL: 500 Internal Server Error on GET /orders")) {
		t.Fatal("expected deterministic contract failure NOT to be classified as infra error")
	}
	if IsInfraError(errors.New("unit test output mentioned exit status 137 and oomkilled")) {
		t.Fatal("expected spoofable free-form substring NOT to be classified as infra error")
	}
	if IsInfraError(nil) {
		t.Fatal("expected nil error to return false")
	}
}

func TestVerifyFullInfraErrorPreservesFastAndRetryBudget(t *testing.T) {
	ctx := context.Background()
	_, eng := setupTestEngine(t, gates.GateHooks{
		RunSecretScan:     func(context.Context, string) error { return nil },
		RunFastStackGates: func(context.Context, string, string, *config.RepoConfig) (int, error) { return 3, nil },
		RunFullStackGates: func(context.Context, string, string, int, *config.RepoConfig) (map[string]string, error) {
			return nil, errors.New("DAST_INFRA_ERROR (schemathesis): exit=137 oom_killed=true elapsed=5s timeout=300s memory=default")
		},
	})
	s0, err := eng.Start(ctx, StartOptions{Slug: "infra-retry", PreApproved: true, BaselineUnitTests: 3})
	if err != nil {
		t.Fatal(err)
	}
	writeValidImpactMap(t, s0.RunDir, []map[string]any{})
	if _, err := eng.CheckArchitect(ctx, s0.RunID); err != nil {
		t.Fatal(err)
	}
	if vf, err := eng.VerifyFast(ctx, s0.RunID); err != nil || !vf.OK {
		t.Fatalf("VerifyFast failed: %+v %v", vf, err)
	}

	// Repeat 4 times: must NEVER mark verify_fast STALE, increment full_gate_attempts, or escalate.
	for i := 1; i <= 4; i++ {
		r, err := eng.VerifyFull(ctx, s0.RunID, nil)
		if err != nil {
			t.Fatalf("attempt %d unexpected err: %v", i, err)
		}
		if r.OK || r.Status != "FAIL" || r.Reason != "INFRA_ERROR" {
			t.Fatalf("attempt %d expected FAIL/INFRA_ERROR, got %+v", i, r)
		}
		if r.Attempt != 0 {
			t.Fatalf("attempt %d expected full_gate_attempts=0, got %d", i, r.Attempt)
		}
	}

	store, err := state.OpenRunStore(eng.Git.RepoRoot, s0.RunID)
	if err != nil {
		t.Fatal(err)
	}
	st, _, err := store.LoadOrRecover()
	if err != nil {
		t.Fatal(err)
	}
	if st.VerifyFast != "GREEN" {
		t.Fatalf("expected verify_fast to remain GREEN after infra errors, got %s", st.VerifyFast)
	}
	if st.FullGateAttempts != 0 {
		t.Fatalf("expected full_gate_attempts=0 after infra errors, got %d", st.FullGateAttempts)
	}
	if st.Status == "ESCALATED" {
		t.Fatal("expected infra errors NOT to escalate run")
	}
}

func TestVerifyFastSecretCheckInfraErrorNotMislabeled(t *testing.T) {
	ctx := context.Background()
	_, eng := setupTestEngine(t, gates.GateHooks{
		RunSecretScan: func(context.Context, string) error {
			return errors.New("DAST_INFRA_ERROR (gitleaks): exit=125 oom_killed=false timed_out=false")
		},
	})
	s0, err := eng.Start(ctx, StartOptions{Slug: "fast-infra", PreApproved: true, BaselineUnitTests: 3})
	if err != nil {
		t.Fatal(err)
	}
	writeValidImpactMap(t, s0.RunDir, []map[string]any{})
	if _, err := eng.CheckArchitect(ctx, s0.RunID); err != nil {
		t.Fatal(err)
	}
	resp, err := eng.VerifyFast(ctx, s0.RunID)
	if err != nil {
		t.Fatal(err)
	}
	if resp.OK || resp.Reason != "INFRA_ERROR" || resp.Attempt != 0 {
		t.Fatalf("expected VerifyFast FAIL/INFRA_ERROR without burning retries, got %+v", resp)
	}
}
