package gates

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

func TestDetectRepoCapabilitiesAndConditionalGates(t *testing.T) {
	// 1. Plain CLI Go repo -> no UI, no SQL, no perf surface.
	cliDir := t.TempDir()
	writeFile(t, filepath.Join(cliDir, "go.mod"), "module example.com/cli\n")
	writeFile(t, filepath.Join(cliDir, "main.go"), "package main\nfunc main() {}\n")
	cliCfg := &config.RepoConfig{Stack: "go", Service: config.ServiceConfig{Type: "cli", ExposedSurfaces: []string{"none"}}}
	cliCaps := DetectRepoCapabilities(cliDir, ".", cliCfg)
	if cliCaps.HasUI || cliCaps.HasSQL || cliCaps.HasPerfSurface {
		t.Fatalf("expected all false for plain CLI repo, got %+v", cliCaps)
	}
	cliDec := EvaluateConditionalGates(cliCaps, ".", []state.ChangedEntry{{Path: "main.go", Status: "M"}}, cliCfg)
	if cliDec["ui_static"].Status != "NOT_APPLICABLE" || cliDec["sql_static"].Status != "NOT_APPLICABLE" || cliDec["perf_deterministic"].Status != "NOT_APPLICABLE" {
		t.Fatalf("expected all NOT_APPLICABLE for CLI repo, got %+v", cliDec)
	}

	// 2. Full-stack repo (UI + SQLite + http-api).
	fsDir := t.TempDir()
	writeFile(t, filepath.Join(fsDir, "package.json"), `{"dependencies":{"svelte":"^5.0.0","better-sqlite3":"^11.0.0"}}`)
	writeFile(t, filepath.Join(fsDir, "src", "App.svelte"), "<main>ok</main>\n")
	writeFile(t, filepath.Join(fsDir, "internal", "math.go"), "package internal\n")
	fsCfg := &config.RepoConfig{Stack: "typescript", Service: config.ServiceConfig{Type: "http-api", ExposedSurfaces: []string{"http"}}}
	fsCaps := DetectRepoCapabilities(fsDir, ".", fsCfg)
	if !fsCaps.HasUI || !fsCaps.HasSQL || !fsCaps.HasPerfSurface {
		t.Fatalf("expected all true for full-stack repo, got %+v", fsCaps)
	}

	// Backend-only diff skips UI, activates SQL.
	backendDec := EvaluateConditionalGates(fsCaps, ".", []state.ChangedEntry{{Path: "internal/math.go", Status: "M"}}, fsCfg)
	if backendDec["ui_static"].Status != "SKIPPED" {
		t.Fatalf("expected ui_static SKIPPED on backend-only diff, got %+v", backendDec["ui_static"])
	}
	if backendDec["sql_static"].Status != "ACTIVE" {
		t.Fatalf("expected sql_static ACTIVE on code diff, got %+v", backendDec["sql_static"])
	}

	// UI diff activates UI + perf_deterministic.
	uiDec := EvaluateConditionalGates(fsCaps, ".", []state.ChangedEntry{{Path: "src/App.svelte", Status: "M"}}, fsCfg)
	if uiDec["ui_static"].Status != "ACTIVE" || uiDec["perf_deterministic"].Status != "ACTIVE" {
		t.Fatalf("expected ui_static & perf_deterministic ACTIVE on UI diff, got %+v", uiDec)
	}
	active, skipped := SplitActiveAndSkipped(uiDec)
	if len(active) == 0 {
		t.Fatalf("expected active gates non-empty, got active=%v skipped=%v", active, skipped)
	}
}

func TestCheckBundleSizeBudget(t *testing.T) {
	dir := t.TempDir()
	// Skipped when unconfigured.
	res, err := CheckBundleSizeBudget(dir, &config.RepoConfig{})
	if err != nil || res.Status != "SKIPPED" {
		t.Fatalf("expected SKIPPED when unconfigured, got res=%+v err=%v", res, err)
	}

	// Pass under budget.
	writeFile(t, filepath.Join(dir, "dist", "app.js"), "console.log('hello');\n")
	cfg := &config.RepoConfig{Perf: config.PerfConfig{MaxBundleKB: 5}}
	res, err = CheckBundleSizeBudget(dir, cfg)
	if err != nil || res.Status != "PASS" || res.AssetCount != 1 {
		t.Fatalf("expected PASS with 1 asset, got res=%+v err=%v", res, err)
	}

	// Fail over budget using incompressible pseudo-random bytes.
	buf := make([]byte, 8192)
	for i := range buf {
		buf[i] = byte((i*73 + 19) ^ (i >> 3))
	}
	writeFile(t, filepath.Join(dir, "dist", "big.js"), string(buf))
	cfg.Perf.MaxBundleKB = 1
	res, err = CheckBundleSizeBudget(dir, cfg)
	if err == nil || !strings.Contains(err.Error(), "PERF_BUNDLE_BUDGET_EXCEEDED") || res.Status != "FAIL" {
		t.Fatalf("expected PERF_BUNDLE_BUDGET_EXCEEDED, got res=%+v err=%v", res, err)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
