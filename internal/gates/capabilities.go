package gates

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

// CapabilityReport captures deterministically detected repository capabilities.
type CapabilityReport struct {
	HasUI          bool   `json:"has_ui"`
	UIReason       string `json:"ui_reason"`
	HasSQL         bool   `json:"has_sql"`
	SQLReason      string `json:"sql_reason"`
	HasPerfSurface bool   `json:"has_perf_surface"`
	PerfReason     string `json:"perf_reason"`
}

// AsMap returns boolean capability flags suitable for state persistence and JSON responses.
func (c CapabilityReport) AsMap() map[string]bool {
	return map[string]bool{
		"has_ui":           c.HasUI,
		"has_sql":          c.HasSQL,
		"has_perf_surface": c.HasPerfSurface,
	}
}

// ConditionalGateDecision records whether a capability-gated check is ACTIVE, SKIPPED, or NOT_APPLICABLE.
type ConditionalGateDecision struct {
	Status string `json:"status"` // ACTIVE | SKIPPED | NOT_APPLICABLE
	Reason string `json:"reason"`
}

var uiExts = map[string]bool{
	".svelte": true,
	".vue":    true,
	".tsx":    true,
	".jsx":    true,
	".html":   true,
	".css":    true,
	".scss":   true,
}

var skipScanDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"dist":         true,
	"build":        true,
	".svelte-kit":  true,
	".next":        true,
	".nuxt":        true,
	"vendor":       true,
	"evals":        true,
}

var uiPackageTokens = []string{
	`"react"`, `"react-dom"`, `"svelte"`, `"@sveltejs/kit"`, `"vue"`,
	`"solid-js"`, `"@angular/core"`, `"next"`, `"nuxt"`, `"astro"`, `"tailwindcss"`,
}

// DetectRepoCapabilities inspects repository files and manifests deterministically to compute
// has_ui, has_sql, and has_perf_surface without LLM discretion.
func DetectRepoCapabilities(repoRoot, serviceRelDir string, cfg *config.RepoConfig) CapabilityReport {
	dir := repoRoot
	if serviceRelDir != "" && serviceRelDir != "." {
		dir = filepath.Join(repoRoot, filepath.FromSlash(serviceRelDir))
	}
	rep := CapabilityReport{
		UIReason:   "no UI templates, stylesheets, or frontend framework deps detected",
		SQLReason:  "no SQL migrations, .sql files, or DB driver manifests detected",
		PerfReason: "no HTTP/gRPC surface, UI bundle, or benchmark targets detected",
	}
	applyConfigCapabilities(dir, cfg, &rep)
	scanRepoCapabilityFiles(dir, &rep)
	applyPerfCapability(cfg, &rep)
	return rep
}

func applyConfigCapabilities(dir string, cfg *config.RepoConfig, rep *CapabilityReport) {
	if cfg != nil && (strings.TrimSpace(cfg.UI.DesignTokens) != "" || strings.TrimSpace(cfg.UI.PrimitivesDir) != "") {
		rep.HasUI = true
		rep.UIReason = "configured via rtam.yaml ui section"
	}
	if cfg != nil && strings.TrimSpace(cfg.Contracts.Migrations) != "" {
		migPath := filepath.Join(dir, filepath.FromSlash(strings.TrimSpace(cfg.Contracts.Migrations)))
		if _, err := os.Stat(migPath); err == nil {
			rep.HasSQL = true
			rep.SQLReason = "configured via contracts.migrations"
		}
	}
	if d := detectSQLDialectFromManifests(dir); d != "" && !rep.HasSQL {
		rep.HasSQL = true
		rep.SQLReason = "detected SQL dialect driver: " + d
	}
}

func applyPerfCapability(cfg *config.RepoConfig, rep *CapabilityReport) {
	if cfg != nil && (cfg.Service.Type == "http-api" || cfg.Service.Type == "grpc-api") {
		rep.HasPerfSurface = true
		rep.PerfReason = "service.type=" + cfg.Service.Type
		return
	}
	if cfg != nil && (cfg.Perf.MaxBundleKB > 0 || cfg.Perf.RunBenchmarks) {
		rep.HasPerfSurface = true
		rep.PerfReason = "configured via rtam.yaml perf section"
		return
	}
	if rep.HasUI {
		rep.HasPerfSurface = true
		rep.PerfReason = "UI asset bundle surface detected"
	}
}

func scanRepoCapabilityFiles(dir string, rep *CapabilityReport) {
	rootPkg := filepath.Join(dir, "package.json")
	checkPackageJSONForUI(rootPkg, rep)
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			return inspectCapabilityDir(d.Name(), rep)
		}
		inspectCapabilityFile(path, rootPkg, d.Name(), rep)
		if rep.HasUI && rep.HasSQL && rep.HasPerfSurface {
			return fs.SkipAll
		}
		return nil
	})
}

func inspectCapabilityDir(name string, rep *CapabilityReport) error {
	if skipScanDirs[name] {
		return filepath.SkipDir
	}
	if name == "benchmarks" && !rep.HasPerfSurface {
		rep.HasPerfSurface = true
		rep.PerfReason = "benchmarks directory detected"
	}
	return nil
}

func inspectCapabilityFile(path, rootPkg, rawName string, rep *CapabilityReport) {
	name := strings.ToLower(rawName)
	ext := filepath.Ext(name)
	if !rep.HasUI && uiExts[ext] {
		rep.HasUI = true
		rep.UIReason = "UI file detected: " + rawName
	}
	if !rep.HasSQL && ext == ".sql" {
		rep.HasSQL = true
		rep.SQLReason = "SQL file detected: " + rawName
	}
	if !rep.HasPerfSurface && isBenchFilename(name) {
		rep.HasPerfSurface = true
		rep.PerfReason = "benchmark file detected: " + rawName
	}
	if name == "package.json" && path != rootPkg {
		checkPackageJSONForUI(path, rep)
	}
}

func isBenchFilename(name string) bool {
	return strings.HasSuffix(name, "_bench_test.go") || strings.HasPrefix(name, "bench_") || strings.Contains(name, ".bench.")
}

func checkPackageJSONForUI(path string, rep *CapabilityReport) {
	if rep.HasUI {
		return
	}
	if raw, err := os.ReadFile(path); err == nil && containsAnyToken(strings.ToLower(string(raw)), uiPackageTokens...) {
		rep.HasUI = true
		rep.UIReason = "frontend framework dependency in " + filepath.Base(path)
	}
}

type diffFileFlags struct {
	hasUI   bool
	hasSQL  bool
	hasCode bool
}

func classifyDiffFiles(serviceRelDir string, entries []state.ChangedEntry) diffFileFlags {
	var f diffFileFlags
	for _, e := range entries {
		if e.Status == "D" {
			continue
		}
		rel := e.Path
		if stripped, ok := config.StripServiceRelDir(e.Path, serviceRelDir); ok {
			rel = stripped
		}
		ext := strings.ToLower(filepath.Ext(rel))
		if uiExts[ext] {
			f.hasUI = true
		}
		if ext == ".sql" {
			f.hasSQL = true
		}
		if isSourceCodeExt(ext) {
			f.hasCode = true
		}
	}
	return f
}

func isSourceCodeExt(ext string) bool {
	switch ext {
	case ".go", ".py", ".cs", ".java", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".svelte", ".vue":
		return true
	default:
		return false
	}
}

// EvaluateConditionalGates determines which conditional checks are ACTIVE, SKIPPED, or NOT_APPLICABLE
// for the given capability report and diff entries.
func EvaluateConditionalGates(caps CapabilityReport, serviceRelDir string, entries []state.ChangedEntry, cfg *config.RepoConfig) map[string]ConditionalGateDecision {
	flags := classifyDiffFiles(serviceRelDir, entries)
	return map[string]ConditionalGateDecision{
		"ui_static":          uiGateDecision(caps, flags),
		"sql_static":         sqlGateDecision(caps, flags),
		"perf_deterministic": perfGateDecision(caps, flags, cfg),
	}
}

func uiGateDecision(caps CapabilityReport, flags diffFileFlags) ConditionalGateDecision {
	if !caps.HasUI {
		return ConditionalGateDecision{Status: "NOT_APPLICABLE", Reason: caps.UIReason}
	}
	if !flags.hasUI {
		return ConditionalGateDecision{Status: "SKIPPED", Reason: "no UI template/style files changed in diff"}
	}
	return ConditionalGateDecision{Status: "ACTIVE", Reason: "UI files changed in diff"}
}

func sqlGateDecision(caps CapabilityReport, flags diffFileFlags) ConditionalGateDecision {
	if !caps.HasSQL {
		return ConditionalGateDecision{Status: "NOT_APPLICABLE", Reason: caps.SQLReason}
	}
	if !flags.hasSQL && !flags.hasCode {
		return ConditionalGateDecision{Status: "SKIPPED", Reason: "no SQL or source files changed in diff"}
	}
	return ConditionalGateDecision{Status: "ACTIVE", Reason: "SQL or source files changed in diff"}
}

func perfGateDecision(caps CapabilityReport, flags diffFileFlags, cfg *config.RepoConfig) ConditionalGateDecision {
	if !caps.HasPerfSurface {
		return ConditionalGateDecision{Status: "NOT_APPLICABLE", Reason: caps.PerfReason}
	}
	if !flags.hasUI && !flags.hasCode && !flags.hasSQL {
		return ConditionalGateDecision{Status: "SKIPPED", Reason: "no code/UI/SQL files changed in diff"}
	}
	if cfg != nil && cfg.Perf.MaxBundleKB <= 0 && !flags.hasUI {
		if cfg.Perf.RunBenchmarks {
			return ConditionalGateDecision{Status: "SKIPPED", Reason: "DEPRECATED: perf.run_benchmarks is deprecated and will be removed in v2.0.0; configure perf.load_enabled or perf.max_bundle_kb"}
		}
		if !cfg.Perf.LoadEnabled {
			return ConditionalGateDecision{Status: "SKIPPED", Reason: "no perf.max_bundle_kb or perf.load_enabled configured"}
		}
		return ConditionalGateDecision{Status: "SKIPPED", Reason: "perf.load_enabled runs in verify-full DAST/runtime phase"}
	}
	return ConditionalGateDecision{Status: "ACTIVE", Reason: "performance surface active for diff"}
}

// SplitActiveAndSkipped partitions conditional gate decisions into sorted active and skipped slices.
func SplitActiveAndSkipped(decisions map[string]ConditionalGateDecision) (active, skipped []string) {
	for _, k := range []string{"ui_static", "sql_static", "perf_deterministic"} {
		d, ok := decisions[k]
		if !ok {
			continue
		}
		if d.Status == "ACTIVE" {
			active = append(active, k)
		} else {
			skipped = append(skipped, k+"="+d.Status)
		}
	}
	return active, skipped
}
