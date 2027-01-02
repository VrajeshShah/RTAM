package engine

import (
	"context"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

func TestDocsOnlyFastPathDowngradeAndGateSkips(t *testing.T) {
	docsEntries := []state.ChangedEntry{{Path: "README.md", Status: "M"}}
	skillEntries := []state.ChangedEntry{{Path: "templates/skills/rtam/SKILL.md", Status: "M"}}
	e := &Engine{
		Loaded: &config.LoadedConfig{ServiceRelDir: "."},
		CIMode: false,
	}
	st := &state.RunState{
		ServiceRelDir: ".",
		DetectedTier:  1, // simulates Stage 0 provisional tier before diff exists
		Tier:          1,
	}
	if !e.isLocalDocsOnly(".", 0, docsEntries, nil) {
		t.Fatalf("expected docs-only local Tier 0 to trigger fast-path")
	}
	if e.isLocalDocsOnly(".", 0, docsEntries, []state.FileRecord{{Path: "README.md", FileMode: "120000"}}) {
		t.Fatalf("expected symlink FileMode 120000 to block docs-only fast-path")
	}
	if e.isLocalDocsOnly(".", 1, docsEntries, nil) {
		t.Fatalf("expected Tier 1 not to trigger docs-only fast-path")
	}
	eCI := &Engine{Loaded: e.Loaded, CIMode: true}
	if eCI.isLocalDocsOnly(".", 0, docsEntries, nil) {
		t.Fatalf("CI mode must never skip gates via docs-only fast-path")
	}
	store, err := state.OpenRunStore(t.TempDir(), "20270102-docsfast00")
	if err != nil {
		t.Fatalf("open run store: %v", err)
	}
	if _, err := store.AppendEvent("RUN_STARTED", map[string]any{
		"run_id": store.RunID, "repo_id": "test", "slug": "docs-fastpath",
		"service_rel_dir": ".", "base_sha": "abcdef1", "tier": 0, "status": "RUNNING",
	}); err != nil {
		t.Fatalf("seed run store: %v", err)
	}
	st.RunID = store.RunID
	st.Slug = "docs-fastpath"
	st.BaseSHA = "abcdef1"
	st.Tier = 0
	st.DetectedTier = 0
	// Plain docs-only requires zero verdict files locally.
	findings, resp, err := e.loadAndValidateVerdicts(context.Background(), store, st, docsEntries, nil)
	if err != nil || resp != nil || len(findings) != 0 {
		t.Fatalf("expected zero verdicts required for plain docs-only, got findings=%d resp=%v err=%v", len(findings), resp, err)
	}
	// Skill templates still require spec-verdict.json (and never security-verdict.json at Tier 0).
	if _, _, err := e.loadAndValidateVerdicts(context.Background(), store, st, skillEntries, nil); err == nil {
		t.Fatalf("expected skill template diff to still require spec-verdict.json")
	}
	// CI mode at Tier 0 still requires spec-verdict.json even for plain docs-only.
	if _, _, err := eCI.loadAndValidateVerdicts(context.Background(), store, st, docsEntries, nil); err == nil {
		t.Fatalf("expected CI mode to still require spec-verdict.json")
	}
	// Case-variant path under templates/skills/rtam/ must still trigger CheckSkillGuardrails.
	if issues := CheckSkillGuardrailsWithReader([]state.ChangedEntry{{Path: "Templates/Skills/rtam/SKILL.md", Status: "M"}}, func(string) ([]byte, error) {
		return []byte("no invariants"), nil
	}); len(issues) == 0 {
		t.Fatalf("expected case-variant SKILL.md to fail CheckSkillGuardrails")
	}
	// runFastStackAndFloor skips RunFastStackGates completely for local docs-only Tier 0.
	fastCalled := false
	e.Hooks.RunFastStackGates = func(_ context.Context, _, _ string, _ *config.RepoConfig) (int, error) {
		fastCalled = true
		return 0, nil
	}
	if resp, err := e.runFastStackAndFloor(context.Background(), store, st, &state.ManifestResult{Entries: docsEntries}, 0); err != nil || resp != nil || fastCalled {
		t.Fatalf("expected RunFastStackGates skipped for local docs-only Tier 0, called=%v resp=%v err=%v", fastCalled, resp, err)
	}
	// runFullGateStep skips RunFullStackGates and marks runtime lanes SKIPPED.
	fullCalled := false
	e.Hooks.RunFullStackGates = func(_ context.Context, _, _ string, _ int, _ *config.RepoConfig) (map[string]string, error) {
		fullCalled = true
		return nil, nil
	}
	gr, resp, err := e.runFullGateStep(context.Background(), store, st, &state.ManifestResult{Entries: docsEntries}, 0)
	if err != nil || resp != nil || fullCalled {
		t.Fatalf("expected RunFullStackGates skipped for local docs-only Tier 0, called=%v resp=%v err=%v", fullCalled, resp, err)
	}
	for _, k := range []string{"integration", "mutation", "dast", "native_sca", "sca_licenses", "contracts"} {
		if gr[k] != "SKIPPED" {
			t.Fatalf("expected %s=SKIPPED, got %q", k, gr[k])
		}
	}
}
