package gates

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

func TestCheckUIConsistencyAndDetectUIGovernance(t *testing.T) {
	repo := t.TempDir()
	primDir := filepath.Join(repo, "src", "components", "ui")
	if err := os.MkdirAll(primDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "src", "app.css"), []byte(":root { --brand: #112233; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pageFile := filepath.Join(repo, "src", "page.tsx")
	if err := os.WriteFile(pageFile, []byte("export const P = () => <button style={{color:'#ff0000'}}>Hi</button>;\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	uiCfg, ok := config.DetectUIGovernance(repo)
	if !ok || uiCfg.DesignTokens != "src/app.css" || uiCfg.PrimitivesDir != "src/components/ui" {
		t.Fatalf("unexpected DetectUIGovernance: %+v ok=%v", uiCfg, ok)
	}
	warns, err := CheckUIConsistency(repo, ".", []state.ChangedEntry{{Path: "src/page.tsx", Status: "A"}}, &config.RepoConfig{UI: uiCfg})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(warns, "\n")
	if !strings.Contains(joined, "UI_TOKEN_DRIFT") || !strings.Contains(joined, "UI_PRIMITIVE_REUSE") {
		t.Fatalf("expected both token drift and primitive reuse warnings, got:\n%s", joined)
	}
	// Missing design_tokens path fails fast.
	if _, err := CheckUIConsistency(repo, ".", nil, &config.RepoConfig{UI: config.UIConfig{EnforceConsistency: true, DesignTokens: "missing.css"}}); err == nil {
		t.Fatal("expected error for missing design_tokens path")
	}
}

func TestCheckUIConsistencyDiffScopingAndA11yRules(t *testing.T) {
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "tokens.css"), []byte(":root { --fg: #111; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(repo, "view.tsx")
	src := strings.Join([]string{
		"const legacy = '#deadbe';",
		"export const V = () => <div onClick={() => {}}><img src='/a.png' /><span style={{color:'#123456'}}>x</span></div>;",
	}, "\n") + "\n"
	if err := os.WriteFile(file, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.RepoConfig{UI: config.UIConfig{EnforceConsistency: true, DesignTokens: "tokens.css"}}
	entries := []state.ChangedEntry{{Path: "view.tsx", Status: "M"}}

	// Deletion-only diff (non-nil map without entry for view.tsx) must NOT scan the entire legacy file.
	if warns, err := CheckUIConsistencyDiff(repo, ".", entries, map[string]map[int]bool{}, cfg); err != nil || len(warns) != 0 {
		t.Fatalf("expected 0 warnings for deletion-only diff, got warns=%v err=%v", warns, err)
	}
	// Added line 2 only: skips legacy line 1 and catches inline style, missing alt, and clickable div.
	diffLines := map[string]map[int]bool{"view.tsx": {2: true}}
	warns, err := CheckUIConsistencyDiff(repo, ".", entries, diffLines, cfg)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(warns, "\n")
	for _, want := range []string{"UI_INLINE_STYLE", "UI_A11Y_IMG_ALT", "UI_A11Y_CLICKABLE"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %s warning, got:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "#deadbe") {
		t.Fatalf("did not expect untouched legacy line 1 in warnings:\n%s", joined)
	}

	// Baseline UI a11y runs even without design_tokens or enforce_consistency, skipping token drift.
	baseCfg := &config.RepoConfig{UI: config.UIConfig{PrimitivesDir: "src/ui"}}
	baseWarns, err := CheckUIConsistencyDiff(repo, ".", entries, diffLines, baseCfg)
	if err != nil {
		t.Fatal(err)
	}
	baseJoined := strings.Join(baseWarns, "\n")
	if !strings.Contains(baseJoined, "UI_A11Y_IMG_ALT") || strings.Contains(baseJoined, "UI_TOKEN_DRIFT") {
		t.Fatalf("expected baseline a11y without UI_TOKEN_DRIFT, got:\n%s", baseJoined)
	}

	// Deprecated perf.run_benchmarks reports v2.0.0 removal clearly.
	decs := EvaluateConditionalGates(CapabilityReport{HasPerfSurface: true}, ".", []state.ChangedEntry{{Path: "main.go", Status: "M"}}, &config.RepoConfig{Perf: config.PerfConfig{RunBenchmarks: true}})
	if d := decs["perf_deterministic"]; d.Status != "SKIPPED" || !strings.Contains(d.Reason, "DEPRECATED") || !strings.Contains(d.Reason, "v2.0.0") {
		t.Fatalf("expected DEPRECATED v2.0.0 perf warning, got %+v", d)
	}
}
