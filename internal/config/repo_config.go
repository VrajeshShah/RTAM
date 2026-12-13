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
	"go":     {"bin", "dist", ".gocache"},
	"python": {".venv", "venv", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", "dist", "build"},
	"dotnet": {"bin", "obj", "TestResults"},
	"java":   {"target", "build", ".gradle", "out"},
}

// RepoConfig models rtam.yaml.
type RepoConfig struct {
	SchemaVersion     int                `yaml:"schema_version" json:"schema_version"`
	Stack             string             `yaml:"stack" json:"stack"`
	Owners            []string           `yaml:"owners,omitempty" json:"owners,omitempty"`
	GateImage         string             `yaml:"gate_image,omitempty" json:"gate_image,omitempty"`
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
		rel, err := filepath.Rel(repoRoot, serviceDir)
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
		abs, err := filepath.Abs(rootOverride)
		if err != nil {
			return "", "", err
		}
		p := filepath.Join(abs, "rtam.yaml")
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, abs, nil
		}
		if personalPath, perr := PersonalConfigPath(abs); perr == nil {
			if st, serr := os.Stat(personalPath); serr == nil && !st.IsDir() {
				return personalPath, abs, nil
			}
		}
		return "", "", fmt.Errorf("rtam.yaml not found in --root %s or personal store (run `rtam init`)", abs)
	}

	cur, err := filepath.Abs(startDir)
	if err != nil {
		return "", "", err
	}
	var stopAt string
	if repoRoot != "" {
		stopAt, _ = filepath.Abs(repoRoot)
	}
	// 1. Repository / team rtam.yaml always takes higher priority.
	walk := cur
	for {
		candidate := filepath.Join(walk, "rtam.yaml")
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
			return candidate, walk, nil
		}
		if stopAt != "" && walk == stopAt {
			break
		}
		parent := filepath.Dir(walk)
		if parent == walk {
			break
		}
		walk = parent
	}

	// 2. Fallback to zero-footprint personal config under ~/.rtam/configs/<repo_id>/rtam.yaml.
	candidates := []string{cur}
	if stopAt != "" && stopAt != cur {
		candidates = append(candidates, stopAt)
	}
	for _, svcDir := range candidates {
		if personalPath, perr := PersonalConfigPath(svcDir); perr == nil {
			if st, serr := os.Stat(personalPath); serr == nil && !st.IsDir() {
				return personalPath, svcDir, nil
			}
		}
	}
	return "", "", errors.New("rtam.yaml not found (run `rtam init` for personal zero-footprint setup or `rtam init --team` for repo config)")
}

func applyDefaults(cfg *RepoConfig, raw ...map[string]any) {
	var rawMap map[string]any
	if len(raw) > 0 {
		rawMap = raw[0]
	}
	hasNestedKey := func(path ...string) bool {
		if rawMap == nil {
			return false
		}
		cur := rawMap
		for i, k := range path {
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
	if cfg.Quality.DiffCoverage.Enabled == nil {
		v := true
		cfg.Quality.DiffCoverage.Enabled = &v
	}
	if cfg.Quality.DiffCoverage.MinLinePercent == 0 && !hasNestedKey("quality", "diff_coverage", "min_line_percent") {
		cfg.Quality.DiffCoverage.MinLinePercent = 80
	}
	if cfg.Quality.Duplication.Enabled == nil {
		v := true
		cfg.Quality.Duplication.Enabled = &v
	}
	if cfg.Quality.Duplication.MaxCloneLines == 0 {
		cfg.Quality.Duplication.MaxCloneLines = 25
	}
	if cfg.Quality.Duplication.MaxDiffPercent == 0 && !hasNestedKey("quality", "duplication", "max_diff_percent") {
		cfg.Quality.Duplication.MaxDiffPercent = 5
	}
	if cfg.Quality.Duplication.IgnoreTestPaths == nil {
		v := true
		cfg.Quality.Duplication.IgnoreTestPaths = &v
	}
	if cfg.Quality.Complexity.Enabled == nil {
		v := true
		cfg.Quality.Complexity.Enabled = &v
	}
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
	if cfg.Quality.DeadCode.Enabled == nil {
		v := true
		cfg.Quality.DeadCode.Enabled = &v
	}
	if cfg.Commands.UnitReportFormat == "" {
		switch cfg.Stack {
		case "go":
			cfg.Commands.UnitReportFormat = "go-json"
		case "dotnet":
			cfg.Commands.UnitReportFormat = "trx"
		default:
			cfg.Commands.UnitReportFormat = "junit"
		}
	}
	if cfg.Contracts.EventsCompatibilityMode == "" {
		cfg.Contracts.EventsCompatibilityMode = "backward"
	}
	if cfg.Mutation.MinEfficacyPercent == 0 && !hasNestedKey("mutation", "min_efficacy_percent") {
		cfg.Mutation.MinEfficacyPercent = 80
	}
	if cfg.Mutation.MinMutantCoveragePercent == 0 && !hasNestedKey("mutation", "min_mutant_coverage_percent") {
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
