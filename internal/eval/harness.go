package eval

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/rtam-dev/rtam/internal/classifier"
	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
	"github.com/rtam-dev/rtam/internal/state"
	"gopkg.in/yaml.v3"
)

// EvalCase defines one deterministic benchmark case under evals/cases/<name>/case.yaml.
type EvalCase struct {
	Name            string `yaml:"name" json:"name"`
	Stack           string `yaml:"stack" json:"stack"`
	Kind            string `yaml:"kind" json:"kind"` // positive_defect | clean_reference | adversarial_state
	ExpectedTier    int    `yaml:"expected_tier" json:"expected_tier"`
	ExpectedOutcome string `yaml:"expected_outcome" json:"expected_outcome"` // PASS | FAIL
	ExpectedReason  string `yaml:"expected_reason,omitempty" json:"expected_reason,omitempty"`
	ExpectedGate    string `yaml:"expected_gate,omitempty" json:"expected_gate,omitempty"`
	BaselineTests   int    `yaml:"baseline_unit_tests,omitempty" json:"baseline_unit_tests,omitempty"`
}

// CaseResult captures the observed outcome and latency of one eval case.
type CaseResult struct {
	Name            string `json:"name"`
	Kind            string `json:"kind"`
	Stack           string `json:"stack"`
	ExpectedOutcome string `json:"expected_outcome"`
	ActualOutcome   string `json:"actual_outcome"`
	ExpectedTier    int    `json:"expected_tier"`
	ActualTier      int    `json:"actual_tier"`
	Reason          string `json:"reason,omitempty"`
	LatencyMS       int64  `json:"latency_ms"`
	Passed          bool   `json:"passed"`
}

// Scorecard summarizes recall, false-positive rate, and latency across all eval cases.
type Scorecard struct {
	TotalCases        int              `json:"total_cases"`
	PassedCases       int              `json:"passed_cases"`
	TruePositives     int              `json:"true_positives"`
	FalseNegatives    int              `json:"false_negatives"`
	TrueNegatives     int              `json:"true_negatives"`
	FalsePositives    int              `json:"false_positives"`
	Recall            float64          `json:"recall"`
	FalsePositiveRate float64          `json:"false_positive_rate"`
	GateLatencyMS     map[string]int64 `json:"gate_latency_ms"`
	Results           []CaseResult     `json:"results"`
}

// RunSuite executes zero-LLM deterministic gate benchmarks across all subdirectories in casesDir.
func RunSuite(ctx context.Context, casesDir string) (*Scorecard, error) {
	entries, err := os.ReadDir(casesDir)
	if err != nil {
		return nil, fmt.Errorf("read eval cases dir %s: %w", casesDir, err)
	}

	sc := &Scorecard{
		GateLatencyMS: map[string]int64{},
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		casePath := filepath.Join(casesDir, entry.Name())
		if _, err := os.Stat(filepath.Join(casePath, "case.yaml")); err != nil {
			continue
		}
		cr, gateKey, err := runSingleCase(ctx, casePath)
		if err != nil {
			return nil, fmt.Errorf("eval case %s: %w", entry.Name(), err)
		}
		sc.TotalCases++
		if cr.Passed {
			sc.PassedCases++
		}
		if gateKey != "" {
			sc.GateLatencyMS[gateKey] += cr.LatencyMS
		}

		switch cr.ExpectedOutcome {
		case "FAIL":
			if cr.ActualOutcome == "FAIL" {
				sc.TruePositives++
			} else {
				sc.FalseNegatives++
			}
		case "PASS":
			if cr.ActualOutcome == "PASS" {
				sc.TrueNegatives++
			} else {
				sc.FalsePositives++
			}
		}
		sc.Results = append(sc.Results, cr)
	}

	if tpfn := sc.TruePositives + sc.FalseNegatives; tpfn > 0 {
		sc.Recall = float64(sc.TruePositives) / float64(tpfn)
	}
	if fptn := sc.FalsePositives + sc.TrueNegatives; fptn > 0 {
		sc.FalsePositiveRate = float64(sc.FalsePositives) / float64(fptn)
	}
	return sc, nil
}

func runSingleCase(ctx context.Context, caseDir string) (CaseResult, string, error) {
	start := time.Now()
	rawYAML, err := os.ReadFile(filepath.Join(caseDir, "case.yaml"))
	if err != nil {
		return CaseResult{}, "", err
	}
	var ec EvalCase
	if err := yaml.Unmarshal(rawYAML, &ec); err != nil {
		return CaseResult{}, "", err
	}
	tmpRepo, gc, baseSHA, loaded, err := prepareEvalRepo(ctx, caseDir)
	if err != nil {
		return CaseResult{}, "", err
	}
	defer func() { _ = os.RemoveAll(tmpRepo) }()

	actualOutcome, reason, actualTier := evaluateEvalRepo(ctx, caseDir, tmpRepo, gc, baseSHA, loaded)
	passed := actualOutcome == ec.ExpectedOutcome && actualTier == ec.ExpectedTier
	if ec.ExpectedReason != "" && !strings.Contains(reason, ec.ExpectedReason) {
		passed = false
	}
	return CaseResult{
		Name: ec.Name, Kind: ec.Kind, Stack: ec.Stack,
		ExpectedOutcome: ec.ExpectedOutcome, ActualOutcome: actualOutcome,
		ExpectedTier: ec.ExpectedTier, ActualTier: actualTier,
		Reason: reason, LatencyMS: time.Since(start).Milliseconds(), Passed: passed,
	}, ec.ExpectedGate, nil
}

func prepareEvalRepo(ctx context.Context, caseDir string) (string, *state.GitClient, string, *config.LoadedConfig, error) {
	tmpRepo, err := os.MkdirTemp("", "rtam-eval-*")
	if err != nil {
		return "", nil, "", nil, err
	}
	baseDir := filepath.Join(caseDir, "base")
	if _, err := os.Stat(baseDir); os.IsNotExist(err) {
		baseDir = filepath.Join(caseDir, "repo")
	}
	if err := copyTree(baseDir, tmpRepo); err != nil {
		_ = os.RemoveAll(tmpRepo)
		return "", nil, "", nil, err
	}
	if err := initTempGitRepo(tmpRepo); err != nil {
		_ = os.RemoveAll(tmpRepo)
		return "", nil, "", nil, err
	}
	gc, err := state.NewGitClient(ctx, tmpRepo)
	if err != nil {
		_ = os.RemoveAll(tmpRepo)
		return "", nil, "", nil, err
	}
	baseSHA, err := gc.RevParse(ctx, "HEAD")
	if err != nil {
		_ = os.RemoveAll(tmpRepo)
		return "", nil, "", nil, err
	}
	afterDir := filepath.Join(caseDir, "after")
	if info, err := os.Stat(afterDir); err == nil && info.IsDir() {
		if err := copyTree(afterDir, tmpRepo); err != nil {
			_ = os.RemoveAll(tmpRepo)
			return "", nil, "", nil, err
		}
	}
	loaded, err := config.DiscoverAndLoad(tmpRepo, "", tmpRepo)
	if err != nil {
		_ = os.RemoveAll(tmpRepo)
		return "", nil, "", nil, err
	}
	return tmpRepo, gc, baseSHA, loaded, nil
}

func evaluateEvalRepo(ctx context.Context, caseDir, tmpRepo string, gc *state.GitClient, baseSHA string, loaded *config.LoadedConfig) (string, string, int) {
	allowedGlobs := config.ResolveAllowedRepoGlobs(loaded.ServiceRelDir, loaded.Config.AllowedPaths, nil)
	manifest, merr := state.BuildSourceManifest(ctx, state.ManifestReq{
		Git:               gc,
		ServiceRelDir:     loaded.ServiceRelDir,
		BaseSHA:           baseSHA,
		AllowedRepoGlobs:  allowedGlobs,
		ProtectedPaths:    loaded.Config.ProtectedPaths,
		ExcludedBuildDirs: loaded.Config.Manifest.ExcludedBuildDirs,
	})
	if merr != nil {
		return "FAIL", merr.Error(), 0
	}
	actualTier, tierErr := classifier.ClassifyDiff(ctx, gc, baseSHA, loaded.ServiceRelDir, manifest.Entries, &loaded.Config)
	if tierErr != nil {
		return "FAIL", tierErr.Error(), actualTier
	}
	checks := []func() error{
		func() error {
			return gates.CheckPolicyTamper(ctx, gc, loaded.ServiceRelDir, "", manifest.Entries, false)
		},
		func() error {
			return gates.CheckSuppressionTokens(ctx, gc, baseSHA, manifest.Entries, loaded.Config.AntiCheat.ExtraSuppressionPatterns)
		},
		func() error {
			return gates.CheckEventSchemasCompatibility(ctx, gates.EventSchemaReq{
				Scanner:   gates.ScannerContext{RepoRoot: tmpRepo, ServiceRelDir: loaded.ServiceRelDir, Entries: manifest.Entries},
				Git:       gc,
				BaseSHA:   baseSHA,
				EventsDir: loaded.Config.Contracts.EventsDir,
				Mode:      loaded.Config.Contracts.EventsCompatibilityMode,
			})
		},
		func() error {
			return checkSQLDestructiveFallback(tmpRepo, loaded.ServiceRelDir, manifest.Entries, loaded.Config.Contracts.Migrations)
		},
		func() error { return checkOptionalComplexityFixture(caseDir) },
	}
	for _, fn := range checks {
		if err := fn(); err != nil {
			return "FAIL", err.Error(), actualTier
		}
	}
	return "PASS", "", actualTier
}

func checkSQLDestructiveFallback(repoRoot, serviceRelDir string, entries []state.ChangedEntry, migrationsDir string) error {
	if migrationsDir == "" {
		return nil
	}
	prefix := strings.TrimSuffix(filepath.ToSlash(migrationsDir), "/") + "/"
	for _, e := range entries {
		if e.Status == "D" || strings.ToLower(filepath.Ext(e.Path)) != ".sql" {
			continue
		}
		rel := e.Path
		if stripped, ok := config.StripServiceRelDir(e.Path, serviceRelDir); ok {
			rel = stripped
		}
		if !strings.HasPrefix(rel, prefix) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(e.Path)))
		if err != nil {
			return err
		}
		for _, stmt := range gates.SplitSQLStatements(string(raw)) {
			low := strings.ToLower(stmt)
			if strings.Contains(low, "drop table") || strings.Contains(low, "drop column") || strings.Contains(low, "truncate table") {
				return fmt.Errorf("OPA_POLICY_VIOLATION (sql_migrations): destructive statement in %s", rel)
			}
			if strings.Contains(low, "create index") && !strings.Contains(low, "concurrently") {
				return fmt.Errorf("OPA_POLICY_VIOLATION (sql_migrations): CREATE INDEX without CONCURRENTLY in %s", rel)
			}
		}
	}
	return nil
}

func checkOptionalComplexityFixture(caseDir string) error {
	csvPath := filepath.Join(caseDir, "lizard.csv")
	raw, err := os.ReadFile(csvPath)
	if err != nil {
		return nil
	}
	funcs, err := gates.ParseLizardCSV(raw)
	if err != nil {
		return err
	}
	res := gates.EvaluateComplexity(nil, funcs, nil, config.ComplexityConfig{
		MaxCCN: 15, MaxNestingDepth: 4, MaxFunctionNLOC: 80, MaxParameters: 6,
	})
	if res.Status == "FAIL" {
		return fmt.Errorf("COMPLEXITY_VIOLATION: %s", strings.Join(res.Violations, "; "))
	}
	return nil
}

// RenderMarkdownScorecard formats a Scorecard as a Markdown report.
func RenderMarkdownScorecard(sc *Scorecard) string {
	var b strings.Builder
	b.WriteString("# RTAM Golden Eval Scorecard\n\n")
	fmt.Fprintf(&b, "- **Cases Passed:** %d / %d\n", sc.PassedCases, sc.TotalCases)
	fmt.Fprintf(&b, "- **Recall:** %.1f%% (TP=%d, FN=%d)\n", sc.Recall*100, sc.TruePositives, sc.FalseNegatives)
	fmt.Fprintf(&b, "- **False-Positive Rate:** %.1f%% (FP=%d, TN=%d)\n\n", sc.FalsePositiveRate*100, sc.FalsePositives, sc.TrueNegatives)
	b.WriteString("| Case | Stack | Expected | Actual | Tier | Latency (ms) | Pass |\n| :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n")
	for _, r := range sc.Results {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %d (want %d) | %d | %v |\n",
			r.Name, r.Stack, r.ExpectedOutcome, r.ActualOutcome, r.ActualTier, r.ExpectedTier, r.LatencyMS, r.Passed)
	}
	return b.String()
}

func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil || rel == "." {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
}

func initTempGitRepo(dir string) error {
	cmds := [][]string{
		{"git", "init"},
		{"git", "config", "user.email", "eval@rtam.dev"},
		{"git", "config", "user.name", "RTAM Eval"},
		{"git", "add", "-A"},
		{"git", "commit", "-m", "eval base"},
	}
	for _, c := range cmds {
		cmd := exec.Command(c[0], c[1:]...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%v failed: %v\n%s", c, err, string(out))
		}
	}
	return nil
}
