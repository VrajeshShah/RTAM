package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

func TestStepRoutingHintMatrix(t *testing.T) {
	cases := []struct {
		name     string
		stage    string
		tier     int
		round    int
		sens     bool
		wantTier string
		wantEff  string
	}{
		{"wiki mechanical", "wiki", 2, 2, true, "fast", "low"},
		{"commit mechanical", "commit", 2, 1, true, "fast", "low"},
		{"summary mechanical", "summary", 1, 0, false, "fast", "low"},
		{"architect tier1", "architect", 1, 0, false, "strong", "high"},
		{"architect tier2", "architect", 2, 0, false, "strong", "high"},
		{"architect sensitive", "architect", 0, 0, true, "strong", "high"},
		{"qa tier0", "qa", 0, 0, false, "fast", "medium"},
		{"qa tier1", "qa", 1, 0, false, "balanced", "high"},
		{"audit tier1 clean", "spec_audit", 1, 0, false, "strong", "high"},
		{"security tier1 clean", "security_audit", 1, 0, false, "balanced", "high"},
		{"audit tier2", "security_audit", 2, 0, false, "strong", "high"},
		{"audit sensitive", "spec_audit", 0, 0, true, "strong", "high"},
		{"audit round1", "audit", 1, 1, false, "strong", "high"},
		{"implement tier0", "implement", 0, 0, false, "strong", "high"},
		{"implement tier1", "implement", 1, 0, false, "strong", "high"},
		{"implement tier2 sensitive", "implement", 2, 0, true, "strong", "high"},
		{"implement convergence2", "implement", 1, 2, false, "strong", "high"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := StepRoutingHint(tc.stage, tc.tier, tc.round, tc.sens)
			if got.Tier != tc.wantTier || got.Effort != tc.wantEff {
				t.Fatalf("got (%s, %s), want (%s, %s)", got.Tier, got.Effort, tc.wantTier, tc.wantEff)
			}
			if got.Reason == "" {
				t.Fatalf("expected non-empty reason")
			}
		})
	}
}

func TestBuildStageRoutingAndSensitivityAndHelper(t *testing.T) {
	if HasSensitiveRoutingPaths([]string{"internal/engine/routing.go", "README.md"}) {
		t.Fatalf("unexpected sensitive match on plain files")
	}
	if !HasSensitiveRoutingPaths([]string{"api/openapi.yaml"}) {
		t.Fatalf("expected sensitive match for openapi.yaml")
	}
	if !HasSensitiveRoutingPaths([]string{"", "db/migrations/001.sql"}) {
		t.Fatalf("expected sensitive match for sql migration")
	}
	plan := BuildStageRouting(1, 0, false)
	for _, k := range []string{"architect", "implement", "qa", "spec_audit", "security_audit", "wiki", "commit"} {
		if _, ok := plan[k]; !ok {
			t.Fatalf("missing stage %q in BuildStageRouting", k)
		}
	}
	hNil := modelHintForState("commit", nil, nil)
	if hNil.Tier != "fast" || hNil.Effort != "low" {
		t.Fatalf("unexpected nil-state hint: %+v", hNil)
	}
	st := &state.RunState{Tier: 1, ConvergenceRound: 0, VerifiedFiles: []string{"internal/auth/token.go"}}
	hAuth := modelHintForState("audit", st, nil)
	if hAuth.Tier != "strong" || hAuth.Effort != "high" {
		t.Fatalf("expected strong/high for auth verified file, got %+v", hAuth)
	}
}

func TestRoutingContainsNoVendorOrModelNames(t *testing.T) {
	forbidden := []string{
		"haiku", "sonnet", "opus", "flash", "gemini", "claude", "codex",
		"copilot", "openai", "anthropic", "gpt-", "llama", "mistral", "deepseek", "qwen",
	}
	routingRaw, err := os.ReadFile("routing.go")
	if err != nil {
		t.Fatalf("read routing.go: %v", err)
	}
	routingLow := strings.ToLower(string(routingRaw))
	for _, tok := range forbidden {
		if strings.Contains(routingLow, tok) {
			t.Fatalf("routing.go must stay vendor-neutral; found forbidden token %q", tok)
		}
	}
	skillPath := filepath.Join("..", "..", "templates", "skills", "rtam", "SKILL.md")
	skillRaw, err := os.ReadFile(skillPath)
	if err != nil {
		t.Fatalf("read SKILL.md: %v", err)
	}
	const marker = "## Model Tier & Effort Routing"
	idx := strings.Index(string(skillRaw), marker)
	if idx < 0 {
		t.Fatalf("SKILL.md missing %q section", marker)
	}
	sec := strings.ToLower(string(skillRaw)[idx:])
	if next := strings.Index(sec[len(marker):], "\n## "); next >= 0 {
		sec = sec[:len(marker)+next]
	}
	for _, tok := range forbidden {
		if strings.Contains(sec, tok) {
			t.Fatalf("SKILL.md routing section must stay vendor-neutral; found forbidden token %q", tok)
		}
	}
}

func TestRoutingCoversDefaultTier2KeywordsGovernanceAndContextUnion(t *testing.T) {
	for _, kw := range config.DefaultTier2Keywords {
		if !HasSensitiveRoutingPaths([]string{"internal/" + kw + "/handler.go"}) {
			t.Fatalf("expected DefaultTier2Keywords token %q to trigger sensitive routing", kw)
		}
	}
	for _, p := range []string{"templates/skills/rtam/SKILL.md", ".agents/x.md", "package.json", "pyproject.toml", "cargo.toml"} {
		if !HasSensitiveRoutingPaths([]string{p}) {
			t.Fatalf("expected governance/manifest path %q to trigger sensitive routing", p)
		}
	}
	rawNil, err := json.Marshal(Response{OK: true, Status: "ESCALATED"})
	if err != nil {
		t.Fatalf("marshal response: %v", err)
	}
	if strings.Contains(string(rawNil), "model_hint") {
		t.Fatalf("expected model_hint omitted when nil, got %s", string(rawNil))
	}

	repo := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	store, err := state.OpenRunStore(repo, "20270102-routingunion")
	if err != nil {
		t.Fatalf("new run store: %v", err)
	}
	_, err = store.AppendEvent("RUN_STARTED", map[string]any{
		"run_id": store.RunID, "repo_id": "test", "slug": "routing-union",
		"service_rel_dir": ".", "base_sha": "abcdef1", "tier": 1, "status": "RUNNING",
		"verified_files": []string{"internal/jwt/verify.go"},
	})
	if err != nil {
		t.Fatalf("append event: %v", err)
	}
	im := []byte(`{"target_files":["README.md"],"behavioral_acceptance_criteria":[],"intent_echo":{"goal":"doc tweak"}}`)
	if err := os.WriteFile(filepath.Join(store.RunDir, "impact-map.json"), im, 0o600); err != nil {
		t.Fatalf("write impact-map: %v", err)
	}
	dig, err := BuildRunContext(context.Background(), repo, store.RunID)
	if err != nil {
		t.Fatalf("BuildRunContext: %v", err)
	}
	if got := dig.Routing["security_audit"]; got.Tier != "strong" || got.Effort != "high" {
		t.Fatalf("expected security_audit strong/high from VerifiedFiles union, got %+v", got)
	}
	if got := dig.Routing["spec_audit"]; got.Tier != "strong" || got.Effort != "high" {
		t.Fatalf("expected spec_audit strong/high from VerifiedFiles union, got %+v", got)
	}

	renamed := manifestEntryPaths([]state.ChangedEntry{{Status: "R", OldPath: "internal/auth/token.go", Path: "internal/misc/helper.go"}})
	if !HasSensitiveRoutingPaths(renamed) {
		t.Fatalf("expected manifestEntryPaths to retain OldPath for sensitive rename check: %+v", renamed)
	}
	nsPaths := parseNameStatusPaths("R100\tinternal/auth/token.go\tinternal/misc/helper.go\nM\tREADME.md\n")
	if !HasSensitiveRoutingPaths(nsPaths) {
		t.Fatalf("expected parseNameStatusPaths to include renamed OldPath: %+v", nsPaths)
	}
	for _, p := range []string{"templates/./skills/rtam/SKILL.md", `templates\skills\rtam\SKILL.md`, "Dockerfile", ".golangci.yml", "build.gradle"} {
		if !HasSensitiveRoutingPaths([]string{p}) {
			t.Fatalf("expected normalized/extra path %q to trigger sensitive routing", p)
		}
	}
}
