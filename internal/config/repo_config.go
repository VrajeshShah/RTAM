package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// RTAMHome resolves ~/.rtam (honoring RTAM_HOME for isolated tests).
func RTAMHome() (string, error) {
	if custom := os.Getenv("RTAM_HOME"); custom != "" {
		return custom, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".rtam"), nil
}

// ComputeRepoID builds `<slug>-<8-char-hash>` from the canonical directory path.
func ComputeRepoID(dirPath string) string {
	clean := filepath.Clean(dirPath)
	base := strings.ToLower(filepath.Base(clean))
	var b strings.Builder
	for _, r := range base {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		slug = "repo"
	}
	sum := sha256.Sum256([]byte(clean))
	return fmt.Sprintf("%s-%s", slug, hex.EncodeToString(sum[:])[:8])
}

// PersonalConfigPath returns ~/.rtam/configs/<repo_id>/rtam.yaml for zero-footprint per-user setups.
func PersonalConfigPath(serviceDir string) (string, error) {
	absDir, err := filepath.Abs(serviceDir)
	if err != nil {
		return "", err
	}
	home, err := RTAMHome()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "configs", ComputeRepoID(absDir), "rtam.yaml"), nil
}

// DefaultTier2Keywords are matched provisionally against --slug/--keywords at Stage 0.
var DefaultTier2Keywords = []string{
	"auth", "authz", "oauth", "jwt", "payment", "billing", "crypto",
	"migration", "schema", "sql", "upload", "deserialize", "secret", "token",
}

// DefaultExcludedBuildDirs lists recognized gitignored build/cache dirs excluded from source manifests.
var DefaultExcludedBuildDirs = map[string][]string{
	"go":         {"bin", "dist", ".gocache"},
	"python":     {".venv", "venv", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", "dist", "build"},
	"dotnet":     {"bin", "obj", "TestResults"},
	"java":       {"target", "build", ".gradle", "out"},
	"typescript": {"node_modules", "dist", "build", ".svelte-kit", ".next", ".nuxt", ".wrangler", "coverage"},
}

// RepoConfig models rtam.yaml.
type RepoConfig struct {
	SchemaVersion     int                `yaml:"schema_version" json:"schema_version"`
	Stack             string             `yaml:"stack" json:"stack"`
	Owners            []string           `yaml:"owners,omitempty" json:"owners,omitempty"`
	GateImages        GateImagesConfig   `yaml:"gate_images,omitempty" json:"gate_images,omitempty"`
	Service           ServiceConfig      `yaml:"service" json:"service"`
	AllowedPaths      []string           `yaml:"allowed_paths,omitempty" json:"allowed_paths,omitempty"`
	ProtectedPaths    []string           `yaml:"protected_paths,omitempty" json:"protected_paths,omitempty"`
	WorktreeCopyFiles []string           `yaml:"worktree_copy_files,omitempty" json:"worktree_copy_files,omitempty"`
	TestPaths         []string           `yaml:"test_paths" json:"test_paths"`
	InfraPaths        []string           `yaml:"infra_paths,omitempty" json:"infra_paths,omitempty"`
	Manifest          ManifestConfig     `yaml:"manifest,omitempty" json:"manifest,omitempty"`
	AntiCheat         AntiCheatConfig    `yaml:"anti_cheat,omitempty" json:"anti_cheat,omitempty"`
	Quality           QualityConfig      `yaml:"quality,omitempty" json:"quality,omitempty"`
	Commands          CommandsConfig     `yaml:"commands,omitempty" json:"commands,omitempty"`
	Contracts         ContractsConfig    `yaml:"contracts,omitempty" json:"contracts,omitempty"`
	RiskTriggers      RiskTriggersConfig `yaml:"risk_triggers,omitempty" json:"risk_triggers,omitempty"`
	Mutation          MutationConfig     `yaml:"mutation,omitempty" json:"mutation,omitempty"`
	DAST              DASTConfig         `yaml:"dast,omitempty" json:"dast,omitempty"`
	UI                UIConfig           `yaml:"ui,omitempty" json:"ui,omitempty"`
	Perf              PerfConfig         `yaml:"perf,omitempty" json:"perf,omitempty"`
}

// GateImagesConfig holds optional per-role @sha256 image pins for strict --ci reproducibility.
// When omitted, RTAM resolves ghcr.io/vrajeshshah/rtam-gates-<role>:<rtam version>.
type GateImagesConfig struct {
	Core string `yaml:"core,omitempty" json:"core,omitempty"`
	DAST string `yaml:"dast,omitempty" json:"dast,omitempty"`
	UI   string `yaml:"ui,omitempty" json:"ui,omitempty"`
}

// ImageForRole returns the configured image pin for role ("core", "dast", or "ui").
func (c *RepoConfig) ImageForRole(role string) string {
	if c == nil {
		return ""
	}
	switch role {
	case "dast":
		return c.GateImages.DAST
	case "ui":
		if c.GateImages.UI != "" {
			return c.GateImages.UI
		}
		return c.UI.RunnerImage
	default:
		return c.GateImages.Core
	}
}

// CoreImage returns the configured core gate image reference (or empty if unpinned).
func (c *RepoConfig) CoreImage() string { return c.ImageForRole("core") }

// DASTImage returns the configured DAST gate image reference (or empty if unpinned).
func (c *RepoConfig) DASTImage() string { return c.ImageForRole("dast") }

// UIImage returns the configured UI gate image reference (or empty if unpinned).
func (c *RepoConfig) UIImage() string { return c.ImageForRole("ui") }

// UIConfig holds optional repository-level design governance pointers and runtime audit settings.
type UIConfig struct {
	DesignTokens       string   `yaml:"design_tokens,omitempty" json:"design_tokens,omitempty"`
	PrimitivesDir      string   `yaml:"primitives_dir,omitempty" json:"primitives_dir,omitempty"`
	EnforceConsistency bool     `yaml:"enforce_consistency,omitempty" json:"enforce_consistency,omitempty"`
	RuntimeEnabled     bool     `yaml:"runtime_enabled,omitempty" json:"runtime_enabled,omitempty"`
	JourneysEnabled    bool     `yaml:"journeys_enabled,omitempty" json:"journeys_enabled,omitempty"`
	JourneysDir        string   `yaml:"journeys_dir,omitempty" json:"journeys_dir,omitempty"`
	RunnerImage        string   `yaml:"runner_image,omitempty" json:"runner_image,omitempty"`
	BaseURL            string   `yaml:"base_url,omitempty" json:"base_url,omitempty"`
	Viewports          []string `yaml:"viewports,omitempty" json:"viewports,omitempty"`
}

// PerfConfig holds optional deterministic performance budgets and smoke load settings.
type PerfConfig struct {
	MaxBundleKB         int    `yaml:"max_bundle_kb,omitempty" json:"max_bundle_kb,omitempty"`
	BundleDir           string `yaml:"bundle_dir,omitempty" json:"bundle_dir,omitempty"`
	RunBenchmarks       bool   `yaml:"run_benchmarks,omitempty" json:"run_benchmarks,omitempty"`
	LoadEnabled         bool   `yaml:"load_enabled,omitempty" json:"load_enabled,omitempty"`
	LoadTool            string `yaml:"load_tool,omitempty" json:"load_tool,omitempty"`
	LoadDurationSeconds int    `yaml:"load_duration_seconds,omitempty" json:"load_duration_seconds,omitempty"`
	LoadRPS             int    `yaml:"load_rps,omitempty" json:"load_rps,omitempty"`
	MaxP95MS            int    `yaml:"max_p95_ms,omitempty" json:"max_p95_ms,omitempty"`
	TargetURL           string `yaml:"target_url,omitempty" json:"target_url,omitempty"`
}

type ServiceConfig struct {
	Type            string   `yaml:"type" json:"type"`
	ExposedSurfaces []string `yaml:"exposed_surfaces" json:"exposed_surfaces"`
}

type ManifestConfig struct {
	ExcludedBuildDirs []string `yaml:"excluded_build_dirs,omitempty" json:"excluded_build_dirs,omitempty"`
}

type AntiCheatConfig struct {
	ExtraSuppressionPatterns []string `yaml:"extra_suppression_patterns,omitempty" json:"extra_suppression_patterns,omitempty"`
}

type QualityConfig struct {
	DiffCoverage DiffCoverageConfig `yaml:"diff_coverage,omitempty" json:"diff_coverage,omitempty"`
	Duplication  DuplicationConfig  `yaml:"duplication,omitempty" json:"duplication,omitempty"`
	Complexity   ComplexityConfig   `yaml:"complexity,omitempty" json:"complexity,omitempty"`
	DeadCode     DeadCodeConfig     `yaml:"dead_code,omitempty" json:"dead_code,omitempty"`
}

type DiffCoverageConfig struct {
	Enabled        *bool   `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	MinLinePercent float64 `yaml:"min_line_percent,omitempty" json:"min_line_percent,omitempty"`
}

type DuplicationConfig struct {
	Enabled         *bool   `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	MaxCloneLines   int     `yaml:"max_clone_lines,omitempty" json:"max_clone_lines,omitempty"`
	MaxDiffPercent  float64 `yaml:"max_diff_percent,omitempty" json:"max_diff_percent,omitempty"`
	IgnoreTestPaths *bool   `yaml:"ignore_test_paths,omitempty" json:"ignore_test_paths,omitempty"`
}

type ComplexityConfig struct {
	Enabled         *bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	MaxCCN          int   `yaml:"max_ccn,omitempty" json:"max_ccn,omitempty"`
	MaxNestingDepth int   `yaml:"max_nesting_depth,omitempty" json:"max_nesting_depth,omitempty"`
	MaxFunctionNLOC int   `yaml:"max_function_nloc,omitempty" json:"max_function_nloc,omitempty"`
	MaxParameters   int   `yaml:"max_parameters,omitempty" json:"max_parameters,omitempty"`
}

type DeadCodeConfig struct {
	Enabled       *bool  `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	WhitelistPath string `yaml:"whitelist_path,omitempty" json:"whitelist_path,omitempty"`
}

type CommandsConfig struct {
	Lint               string `yaml:"lint,omitempty" json:"lint,omitempty"`
	StaticAnalyze      string `yaml:"static_analyze,omitempty" json:"static_analyze,omitempty"`
	NativeSCA          string `yaml:"native_sca,omitempty" json:"native_sca,omitempty"`
	Unit               string `yaml:"unit,omitempty" json:"unit,omitempty"`
	UnitReportFormat   string `yaml:"unit_report_format,omitempty" json:"unit_report_format,omitempty"`
	UnitReportPath     string `yaml:"unit_report_path,omitempty" json:"unit_report_path,omitempty"`
	CoverageReportPath string `yaml:"coverage_report_path,omitempty" json:"coverage_report_path,omitempty"`
	Integration        string `yaml:"integration,omitempty" json:"integration,omitempty"`
	Mutate             string `yaml:"mutate,omitempty" json:"mutate,omitempty"`
	ArchFitness        string `yaml:"arch_fitness,omitempty" json:"arch_fitness,omitempty"`
}

type ContractsConfig struct {
	OpenAPI                 string `yaml:"openapi,omitempty" json:"openapi,omitempty"`
	ProtoDir                string `yaml:"proto_dir,omitempty" json:"proto_dir,omitempty"`
	EventsDir               string `yaml:"events_dir,omitempty" json:"events_dir,omitempty"`
	EventsCompatibilityMode string `yaml:"events_compatibility_mode,omitempty" json:"events_compatibility_mode,omitempty"`
	Migrations              string `yaml:"migrations,omitempty" json:"migrations,omitempty"`
	SQLDialect              string `yaml:"sql_dialect,omitempty" json:"sql_dialect,omitempty"`
	SQLExplainEnabled       bool   `yaml:"sql_explain_enabled,omitempty" json:"sql_explain_enabled,omitempty"`
	SQLExplainQueriesDir    string `yaml:"sql_explain_queries_dir,omitempty" json:"sql_explain_queries_dir,omitempty"`
	SQLExplainDSN           string `yaml:"sql_explain_dsn,omitempty" json:"sql_explain_dsn,omitempty"`
	BreakingPolicy          string `yaml:"breaking_policy,omitempty" json:"breaking_policy,omitempty"`
	IndexPath               string `yaml:"index_path,omitempty" json:"index_path,omitempty"`
}

type RiskTriggersConfig struct {
	Tier2Paths        []string `yaml:"tier2_paths,omitempty" json:"tier2_paths,omitempty"`
	Tier2Keywords     []string `yaml:"tier2_keywords,omitempty" json:"tier2_keywords,omitempty"`
	Tier2LOCThreshold int      `yaml:"tier2_loc_threshold,omitempty" json:"tier2_loc_threshold,omitempty"`
	Lockfiles         []string `yaml:"lockfiles,omitempty" json:"lockfiles,omitempty"`
}

type MutationConfig struct {
	MinEfficacyPercent       float64 `yaml:"min_efficacy_percent,omitempty" json:"min_efficacy_percent,omitempty"`
	MinMutantCoveragePercent float64 `yaml:"min_mutant_coverage_percent,omitempty" json:"min_mutant_coverage_percent,omitempty"`
	CampaignTimeoutSeconds   int     `yaml:"campaign_timeout_seconds,omitempty" json:"campaign_timeout_seconds,omitempty"`
	OnTimeout                string  `yaml:"on_timeout,omitempty" json:"on_timeout,omitempty"`
}

type DASTConfig struct {
	ComposeFile           string `yaml:"compose_file,omitempty" json:"compose_file,omitempty"`
	Dockerfile            string `yaml:"dockerfile,omitempty" json:"dockerfile,omitempty"`
	BuildContext          string `yaml:"build_context,omitempty" json:"build_context,omitempty"`
	Port                  int    `yaml:"port,omitempty" json:"port,omitempty"`
	StartupTimeoutSeconds int    `yaml:"startup_timeout_seconds,omitempty" json:"startup_timeout_seconds,omitempty"`
	HealthURL             string `yaml:"health_url,omitempty" json:"health_url,omitempty"`
	AuthSeedCmd           string `yaml:"auth_seed_cmd,omitempty" json:"auth_seed_cmd,omitempty"`
	AuthSeedInNetwork     bool   `yaml:"auth_seed_in_network,omitempty" json:"auth_seed_in_network,omitempty"`
	ZapRules              string `yaml:"zap_rules,omitempty" json:"zap_rules,omitempty"`
	ScannerMemory         string `yaml:"scanner_memory,omitempty" json:"scanner_memory,omitempty"`
	ScannerTimeoutSeconds int    `yaml:"scanner_timeout_seconds,omitempty" json:"scanner_timeout_seconds,omitempty"`
}

// LoadedConfig bundles parsed rtam.yaml with resolved paths.
type LoadedConfig struct {
	Config        RepoConfig
	ConfigPath    string
	ServiceDir    string
	RepoRoot      string
	ServiceRelDir string // "." if at repo root, otherwise forward-slash relative path
	RawBytes      []byte
}

// DiscoverAndLoad locates rtam.yaml (nearest parent from startDir or explicit rootOverride) and validates it.
func DiscoverAndLoad(startDir, rootOverride, repoRoot string) (*LoadedConfig, error) {
	cfgPath, serviceDir, err := locateConfig(startDir, rootOverride, repoRoot)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", cfgPath, err)
	}
	cfg, err := ParseAndValidate(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", cfgPath, err)
	}

	relDir := "."
	if repoRoot != "" {
		normRoot, normSvc := repoRoot, serviceDir
		if r, rerr := filepath.EvalSymlinks(repoRoot); rerr == nil {
			normRoot = r
		}
		if s, serr := filepath.EvalSymlinks(serviceDir); serr == nil {
			normSvc = s
		}
		rel, err := filepath.Rel(normRoot, normSvc)
		if err != nil {
			return nil, fmt.Errorf("compute service_rel_dir: %w", err)
		}
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, "..") {
			return nil, fmt.Errorf("service dir %s is outside repo root %s", serviceDir, repoRoot)
		}
		relDir = rel
	}

	return &LoadedConfig{
		Config:        *cfg,
		ConfigPath:    cfgPath,
		ServiceDir:    serviceDir,
		RepoRoot:      repoRoot,
		ServiceRelDir: relDir,
		RawBytes:      raw,
	}, nil
}

// ParseAndValidate parses YAML bytes, validates against rtam.schema.json, and applies defaults.
func ParseAndValidate(raw []byte) (*RepoConfig, error) {
	var generic any
	if err := yaml.Unmarshal(raw, &generic); err != nil {
		return nil, fmt.Errorf("parse yaml: %w", err)
	}
	jsonBytes, err := json.Marshal(generic)
	if err != nil {
		return nil, fmt.Errorf("normalize yaml to json: %w", err)
	}
	if err := ValidateJSON("rtam.schema.json", jsonBytes); err != nil {
		return nil, err
	}

	var cfg RepoConfig
	if err := json.Unmarshal(jsonBytes, &cfg); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	var rawMap map[string]any
	_ = json.Unmarshal(jsonBytes, &rawMap)
	applyDefaults(&cfg, rawMap)
	if err := validatePathSafety(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func locateConfig(startDir, rootOverride, repoRoot string) (string, string, error) {
	if rootOverride != "" {
		return locateConfigRootOverride(rootOverride)
	}
	cur, err := filepath.Abs(startDir)
	if err != nil {
		return "", "", err
	}
	var stopAt string
	if repoRoot != "" {
		if absStop, aerr := filepath.Abs(repoRoot); aerr == nil {
			stopAt = absStop
		}
	}
	if cfgPath, svcDir, ok := walkForRepoConfig(cur, stopAt); ok {
		return cfgPath, svcDir, nil
	}
	if cfgPath, svcDir, ok := lookupPersonalConfig(cur, stopAt); ok {
		return cfgPath, svcDir, nil
	}
	return "", "", errors.New("rtam.yaml not found (run `rtam init` for personal zero-footprint setup or `rtam init --team` for repo config)")
}

func locateConfigRootOverride(rootOverride string) (string, string, error) {
	abs, err := filepath.Abs(rootOverride)
	if err != nil {
		return "", "", err
	}
	p := filepath.Join(abs, "rtam.yaml")
	if isRegularFile(p) {
		return p, abs, nil
	}
	if personalPath, perr := PersonalConfigPath(abs); perr == nil && isRegularFile(personalPath) {
		return personalPath, abs, nil
	}
	return "", "", fmt.Errorf("rtam.yaml not found in --root %s or personal store (run `rtam init`)", abs)
}

func walkForRepoConfig(startAbs, stopAt string) (string, string, bool) {
	walk := startAbs
	for {
		candidate := filepath.Join(walk, "rtam.yaml")
		if isRegularFile(candidate) {
			return candidate, walk, true
		}
		if stopAt != "" && walk == stopAt {
			return "", "", false
		}
		parent := filepath.Dir(walk)
		if parent == walk {
			return "", "", false
		}
		walk = parent
	}
}

func lookupPersonalConfig(cur, stopAt string) (string, string, bool) {
	candidates := []string{cur}
	if stopAt != "" && stopAt != cur {
		candidates = append(candidates, stopAt)
	}
	for _, svcDir := range candidates {
		if personalPath, perr := PersonalConfigPath(svcDir); perr == nil && isRegularFile(personalPath) {
			return personalPath, svcDir, true
		}
	}
	return "", "", false
}

func isRegularFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func applyDefaults(cfg *RepoConfig, raw ...map[string]any) {
	var rawMap map[string]any
	if len(raw) > 0 {
		rawMap = raw[0]
	}
	applyPathAndRiskDefaults(cfg)
	applyQualityDefaults(cfg, rawMap)
	applyExecutionDefaults(cfg, rawMap)
}

func hasRawNestedKey(rawMap map[string]any, path ...string) bool {
	cur := rawMap
	for i, k := range path {
		if cur == nil {
			return false
		}
		v, ok := cur[k]
		if !ok {
			return false
		}
		if i == len(path)-1 {
			return true
		}
		next, ok := v.(map[string]any)
		if !ok {
			return false
		}
		cur = next
	}
	return false
}

func applyPathAndRiskDefaults(cfg *RepoConfig) {
	if len(cfg.AllowedPaths) == 0 {
		cfg.AllowedPaths = []string{"**"}
	}
	if len(cfg.ProtectedPaths) == 0 && len(cfg.WorktreeCopyFiles) > 0 {
		cfg.ProtectedPaths = append([]string(nil), cfg.WorktreeCopyFiles...)
	}
	if len(cfg.Manifest.ExcludedBuildDirs) == 0 {
		if def, ok := DefaultExcludedBuildDirs[cfg.Stack]; ok {
			cfg.Manifest.ExcludedBuildDirs = append([]string(nil), def...)
		}
	}
	if len(cfg.RiskTriggers.Tier2Keywords) == 0 {
		cfg.RiskTriggers.Tier2Keywords = append([]string(nil), DefaultTier2Keywords...)
	}
	if cfg.RiskTriggers.Tier2LOCThreshold == 0 {
		cfg.RiskTriggers.Tier2LOCThreshold = 400
	}
}

func applyQualityDefaults(cfg *RepoConfig, rawMap map[string]any) {
	setBoolDefault(&cfg.Quality.DiffCoverage.Enabled, true)
	if cfg.Quality.DiffCoverage.MinLinePercent == 0 && !hasRawNestedKey(rawMap, "quality", "diff_coverage", "min_line_percent") {
		cfg.Quality.DiffCoverage.MinLinePercent = 80
	}
	setBoolDefault(&cfg.Quality.Duplication.Enabled, true)
	if cfg.Quality.Duplication.MaxCloneLines == 0 {
		cfg.Quality.Duplication.MaxCloneLines = 25
	}
	if cfg.Quality.Duplication.MaxDiffPercent == 0 && !hasRawNestedKey(rawMap, "quality", "duplication", "max_diff_percent") {
		cfg.Quality.Duplication.MaxDiffPercent = 5
	}
	setBoolDefault(&cfg.Quality.Duplication.IgnoreTestPaths, true)
	setBoolDefault(&cfg.Quality.Complexity.Enabled, true)
	if cfg.Quality.Complexity.MaxCCN == 0 {
		cfg.Quality.Complexity.MaxCCN = 15
	}
	if cfg.Quality.Complexity.MaxNestingDepth == 0 {
		cfg.Quality.Complexity.MaxNestingDepth = 4
	}
	if cfg.Quality.Complexity.MaxFunctionNLOC == 0 {
		cfg.Quality.Complexity.MaxFunctionNLOC = 80
	}
	if cfg.Quality.Complexity.MaxParameters == 0 {
		cfg.Quality.Complexity.MaxParameters = 6
	}
	setBoolDefault(&cfg.Quality.DeadCode.Enabled, true)
}

func setBoolDefault(target **bool, def bool) {
	if *target == nil {
		v := def
		*target = &v
	}
}

func applyExecutionDefaults(cfg *RepoConfig, rawMap map[string]any) {
	if cfg.Commands.UnitReportFormat == "" {
		cfg.Commands.UnitReportFormat = defaultUnitReportFormat(cfg.Stack)
	}
	if cfg.Contracts.EventsCompatibilityMode == "" {
		cfg.Contracts.EventsCompatibilityMode = "backward"
	}
	if cfg.Mutation.MinEfficacyPercent == 0 && !hasRawNestedKey(rawMap, "mutation", "min_efficacy_percent") {
		cfg.Mutation.MinEfficacyPercent = 80
	}
	if cfg.Mutation.MinMutantCoveragePercent == 0 && !hasRawNestedKey(rawMap, "mutation", "min_mutant_coverage_percent") {
		cfg.Mutation.MinMutantCoveragePercent = 70
	}
	if cfg.Mutation.CampaignTimeoutSeconds == 0 {
		cfg.Mutation.CampaignTimeoutSeconds = 120
	}
	if cfg.Mutation.OnTimeout == "" {
		cfg.Mutation.OnTimeout = "fail"
	}
	if cfg.DAST.StartupTimeoutSeconds == 0 {
		cfg.DAST.StartupTimeoutSeconds = 60
	}
}

func defaultUnitReportFormat(stack string) string {
	switch stack {
	case "go":
		return "go-json"
	case "dotnet":
		return "trx"
	default:
		return "junit"
	}
}

func validatePathSafety(cfg *RepoConfig) error {
	checkList := func(field string, items []string) error {
		for _, item := range items {
			norm := filepath.ToSlash(item)
			if path.IsAbs(norm) || strings.HasPrefix(norm, "../") || strings.Contains(norm, "/../") || norm == ".." {
				return fmt.Errorf("%s contains unsafe path %q", field, item)
			}
		}
		return nil
	}
	for _, check := range []struct {
		name  string
		items []string
	}{
		{"allowed_paths", cfg.AllowedPaths},
		{"protected_paths", cfg.ProtectedPaths},
		{"worktree_copy_files", cfg.WorktreeCopyFiles},
		{"test_paths", cfg.TestPaths},
		{"infra_paths", cfg.InfraPaths},
		{"manifest.excluded_build_dirs", cfg.Manifest.ExcludedBuildDirs},
		{"risk_triggers.tier2_paths", cfg.RiskTriggers.Tier2Paths},
		{"risk_triggers.lockfiles", cfg.RiskTriggers.Lockfiles},
		{"contracts", []string{cfg.Contracts.OpenAPI, cfg.Contracts.ProtoDir, cfg.Contracts.EventsDir, cfg.Contracts.Migrations, cfg.Contracts.IndexPath}},
		{"dast", []string{cfg.DAST.ComposeFile, cfg.DAST.Dockerfile, cfg.DAST.BuildContext}},
	} {
		if err := checkList(check.name, check.items); err != nil {
			return err
		}
	}
	return nil
}

// StripServiceRelDir strips serviceRelDir prefix from a repo-root path. Returns ("", false) if outside serviceDir.
func StripServiceRelDir(repoRelPath, serviceRelDir string) (string, bool) {
	p := strings.TrimPrefix(filepath.ToSlash(repoRelPath), "./")
	svc := strings.TrimPrefix(filepath.ToSlash(serviceRelDir), "./")
	if svc == "" || svc == "." {
		return p, true
	}
	prefix := strings.TrimSuffix(svc, "/") + "/"
	if !strings.HasPrefix(p, prefix) {
		return "", false
	}
	return strings.TrimPrefix(p, prefix), true
}

// ResolveAllowedRepoGlobs expands service-relative allowed_paths and extra repo-root globs into repo-root globs.
func ResolveAllowedRepoGlobs(serviceRelDir string, allowedPaths, extraRepoGlobs []string) []string {
	var out []string
	svc := strings.TrimSuffix(strings.TrimPrefix(filepath.ToSlash(serviceRelDir), "./"), "/")
	for _, g := range allowedPaths {
		g = strings.TrimPrefix(filepath.ToSlash(g), "./")
		if svc == "" || svc == "." {
			out = append(out, g)
		} else {
			out = append(out, svc+"/"+g)
		}
	}
	for _, g := range extraRepoGlobs {
		out = append(out, strings.TrimPrefix(filepath.ToSlash(g), "./"))
	}
	return out
}

// GlobMatch matches forward-slash paths against globs supporting `**`, `*`, and `?`.
func GlobMatch(pattern, target string) bool {
	pattern = strings.TrimPrefix(filepath.ToSlash(pattern), "./")
	target = strings.TrimPrefix(filepath.ToSlash(target), "./")
	if pattern == "**" {
		return true
	}
	patSegs := splitClean(pattern)
	tgtSegs := splitClean(target)
	return matchSegments(patSegs, tgtSegs)
}

// MatchesAny returns true if target matches any glob pattern in patterns.
func MatchesAny(patterns []string, target string) bool {
	for _, p := range patterns {
		if GlobMatch(p, target) {
			return true
		}
	}
	return false
}

func splitClean(s string) []string {
	if s == "" || s == "." {
		return nil
	}
	parts := strings.Split(s, "/")
	var out []string
	for _, p := range parts {
		if p != "" && p != "." {
			out = append(out, p)
		}
	}
	return out
}

func matchSegments(pat, tgt []string) bool {
	if len(pat) == 0 {
		return len(tgt) == 0
	}
	if pat[0] == "**" {
		for len(pat) > 1 && pat[1] == "**" {
			pat = pat[1:]
		}
		if len(pat) == 1 {
			return true
		}
		for i := 0; i <= len(tgt); i++ {
			if matchSegments(pat[1:], tgt[i:]) {
				return true
			}
		}
		return false
	}
	if len(tgt) == 0 {
		return false
	}
	ok, err := path.Match(pat[0], tgt[0])
	if err != nil || !ok {
		return false
	}
	return matchSegments(pat[1:], tgt[1:])
}
