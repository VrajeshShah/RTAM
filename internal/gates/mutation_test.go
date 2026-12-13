package gates

import (
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
)

func TestNormalizedMutationParsersAndThresholds(t *testing.T) {
	cfg := config.MutationConfig{
		MinEfficacyPercent:       80,
		MinMutantCoveragePercent: 70,
		CampaignTimeoutSeconds:   120,
		OnTimeout:                "fail",
	}

	// Gremlins: 9 killed, 1 lived, 0 uncovered -> 90% efficacy, 100% coverage -> PASS.
	gRes, err := ParseGremlinsJSON([]byte(`{"killed":9,"lived":1,"timed_out":0,"not_covered":0}`), cfg)
	if err != nil || gRes.Status != MutationPass || gRes.EfficacyPct != 90 {
		t.Fatalf("expected Gremlins PASS 90%%, got %+v %v", gRes, err)
	}

	// Stryker: 4 killed, 0 lived, 4 NoCoverage -> 50% coverage < 70% -> MUTANTS_UNCOVERED.
	sJSON := `{"files":{"A.cs":{"mutants":[{"status":"Killed"},{"status":"Killed"},{"status":"Killed"},{"status":"Killed"},{"status":"NoCoverage"},{"status":"NoCoverage"},{"status":"NoCoverage"},{"status":"NoCoverage"}]}}}`
	sRes, err := ParseStrykerJSON([]byte(sJSON), cfg)
	if err != nil || sRes.Status != MutationUncovered {
		t.Fatalf("expected MUTANTS_UNCOVERED, got %+v %v", sRes, err)
	}

	// Mutmut: 0 eligible mutants -> NO_ELIGIBLE_MUTANTS.
	mRes, err := ParseMutmutJSON([]byte(`{"killed":0,"survived":0,"timeout":0,"no_tests":0,"skipped":2}`), cfg)
	if err != nil || mRes.Status != MutationNoEligibleMutants {
		t.Fatalf("expected NO_ELIGIBLE_MUTANTS, got %+v %v", mRes, err)
	}

	// PITest XML: 8 killed, 2 survived -> PASS.
	pXML := `<mutations><mutation status="KILLED"/><mutation status="KILLED"/><mutation status="KILLED"/><mutation status="KILLED"/><mutation status="KILLED"/><mutation status="KILLED"/><mutation status="KILLED"/><mutation status="KILLED"/><mutation status="SURVIVED"/><mutation status="SURVIVED"/></mutations>`
	pRes, err := ParsePITestXML([]byte(pXML), cfg)
	if err != nil || pRes.Status != MutationPass {
		t.Fatalf("expected PITest PASS, got %+v %v", pRes, err)
	}

	// Timeout: fail closed vs opt-in warn.
	tFail := EvaluateMutationThresholds(MutationResult{CampaignTimedOut: true}, cfg)
	if tFail.Status != MutationTimeout {
		t.Fatalf("expected MUTATION_TIMEOUT, got %+v", tFail)
	}
	cfgWarn := cfg
	cfgWarn.OnTimeout = "warn"
	tWarn := EvaluateMutationThresholds(MutationResult{CampaignTimedOut: true}, cfgWarn)
	if tWarn.Status != MutationPass {
		t.Fatalf("expected warn on timeout to PASS, got %+v", tWarn)
	}
}
