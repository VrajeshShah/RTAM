package engine

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

func TestDoctorBootstrapAndCaptureRule(t *testing.T) {
	ctx := context.Background()
	t.Setenv("RTAM_HOME", t.TempDir())
	assertDoctorAndSHA256Bootstrap(ctx, t)
	assertTarGzBootstrap(ctx, t)
	plat := setupFakePlatformDir(t)
	assertCaptureRuleAndSetup(ctx, t, plat)
	assertSkillsAndUninstallCleanup(ctx, t)
}

func assertDoctorAndSHA256Bootstrap(ctx context.Context, t *testing.T) {
	t.Helper()
	rep := RunDoctor(ctx, &config.RepoConfig{Stack: "go", GateImages: config.GateImagesConfig{Core: "localhost/rtam-gates-core:dev"}})
	if len(rep.Checks) == 0 {
		t.Fatal("expected doctor checks")
	}
	srcBin := filepath.Join(t.TempDir(), "dummy-tool")
	content := []byte("#!/bin/sh\necho ok\n")
	if err := os.WriteFile(srcBin, content, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallVerifiedTool(ctx, BootstrapTool{
		Name: "dummy", URL: "file://" + srcBin, SHA256: strings.Repeat("0", 64),
	}); err == nil || !strings.Contains(err.Error(), "BOOTSTRAP_SHA256_MISMATCH") {
		t.Fatalf("expected BOOTSTRAP_SHA256_MISMATCH, got %v", err)
	}
	sum := sha256.Sum256(content)
	installed, err := InstallVerifiedTool(ctx, BootstrapTool{
		Name: "dummy", URL: "file://" + srcBin, SHA256: hex.EncodeToString(sum[:]),
	})
	if err != nil {
		t.Fatalf("expected verified bootstrap install, got %v", err)
	}
	if _, err := os.Stat(installed); err != nil {
		t.Fatal(err)
	}
}

func assertTarGzBootstrap(ctx context.Context, t *testing.T) {
	t.Helper()
	var tgzBuf bytes.Buffer
	gw := gzip.NewWriter(&tgzBuf)
	tw := tar.NewWriter(gw)
	binBytes := []byte("#!/bin/sh\necho extracted\n")
	if err := tw.WriteHeader(&tar.Header{Name: "bin/mytool", Mode: 0o755, Size: int64(len(binBytes))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(binBytes); err != nil {
		t.Fatal(err)
	}
	_ = tw.Close()
	_ = gw.Close()
	tgzPath := filepath.Join(t.TempDir(), "mytool.tar.gz")
	if err := os.WriteFile(tgzPath, tgzBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	tgzSum := sha256.Sum256(tgzBuf.Bytes())
	extractedPath, err := InstallVerifiedTool(ctx, BootstrapTool{
		Name: "mytool", URL: "file://" + tgzPath, SHA256: hex.EncodeToString(tgzSum[:]),
	})
	if err != nil {
		t.Fatalf("expected tar.gz bootstrap install, got %v", err)
	}
	if gotBin, rerr := os.ReadFile(extractedPath); rerr != nil || string(gotBin) != string(binBytes) {
		t.Fatalf("unexpected extracted binary content: %q (%v)", string(gotBin), rerr)
	}
}

func setupFakePlatformDir(t *testing.T) string {
	t.Helper()
	plat := t.TempDir()
	_ = os.MkdirAll(filepath.Join(plat, "policies", "incident-rules"), 0o755)
	_ = os.MkdirAll(filepath.Join(plat, "containers", "gate-runner", "rules", "opengrep"), 0o755)
	_ = os.MkdirAll(filepath.Join(plat, "evals", "cases"), 0o755)
	return plat
}

func assertCaptureRuleAndSetup(ctx context.Context, t *testing.T, plat string) {
	t.Helper()
	if _, err := CaptureRule(t.TempDir(), "bad-sql", "rego", "INC-1"); err == nil || !strings.Contains(err.Error(), "NOT_PLATFORM_REPO") {
		t.Fatalf("expected NOT_PLATFORM_REPO, got %v", err)
	}
	res, err := CaptureRule(plat, "no-raw-sleep", "opengrep", "SEV-42")
	if err != nil {
		t.Fatalf("CaptureRule failed: %v", err)
	}
	if _, err := os.Stat(res.RulePath); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(res.EvalCaseDir, "case.yaml")); err != nil {
		t.Fatal(err)
	}
	if allStacks, err := ParseSetupStacks("all"); err != nil || len(allStacks) != 5 {
		t.Fatalf("expected 5 stacks for all, got %v (err=%v)", allStacks, err)
	}
	if plan := BuildSetupPlan(ctx, []string{"go", "python"}, "container", config.GateImagesConfig{}, plat); plan.ScannerMode != "container" || len(plan.Prerequisites) == 0 {
		t.Fatalf("unexpected setup plan: %+v", plan)
	}
}

func assertSkillsAndUninstallCleanup(ctx context.Context, t *testing.T) {
	t.Helper()
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("RTAM_HOME", filepath.Join(fakeHome, ".rtam"))
	_ = os.MkdirAll(filepath.Join(fakeHome, ".rtam", "cache", "tools"), 0o700)
	_ = os.WriteFile(filepath.Join(fakeHome, ".rtam", "cache", "tools", "gitleaks"), []byte("bin"), 0o755)

	userSkillDirs, err := SkillTargetDirs("all")
	if err != nil || len(userSkillDirs) != 4 {
		t.Fatalf("expected 4 user skill dirs, got %v (err=%v)", userSkillDirs, err)
	}
	for _, d := range userSkillDirs {
		if err := InstallEmbeddedSkill(d); err != nil {
			t.Fatalf("InstallEmbeddedSkill(%s): %v", d, err)
		}
		if _, err := os.Stat(filepath.Join(d, "SKILL.md")); err != nil {
			t.Fatalf("missing SKILL.md in %s", d)
		}
	}
	if ures, err := Uninstall(ctx, false, false); err != nil || !ures.OK {
		t.Fatalf("Uninstall failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(fakeHome, ".rtam")); !os.IsNotExist(err) {
		t.Fatalf("expected ~/.rtam to be completely removed, got err=%v", err)
	}
	for _, d := range userSkillDirs {
		if _, err := os.Stat(d); !os.IsNotExist(err) {
			t.Fatalf("expected user skill dir %s to be removed, got err=%v", d, err)
		}
	}
}

func TestPersonalZeroFootprintAndTeamPriority(t *testing.T) {
	t.Setenv("RTAM_HOME", t.TempDir())
	assertPersonalVsTeamPriority(t, t.TempDir())
	assertZeroThresholdsAndNoEligibleMutants(t)
}

func assertPersonalVsTeamPriority(t *testing.T, repo string) {
	t.Helper()
	personalPath, err := config.PersonalConfigPath(repo)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(personalPath), 0o700); err != nil {
		t.Fatal(err)
	}
	personalCfg := "schema_version: 1\nstack: python\nservice:\n  type: cli\n  exposed_surfaces: [none]\ntest_paths: ['tests/**']\n"
	if err := os.WriteFile(personalPath, []byte(personalCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.DiscoverAndLoad(repo, "", repo)
	if err != nil || loaded.ConfigPath != personalPath || loaded.Config.Stack != "python" || loaded.ServiceDir != repo {
		t.Fatalf("unexpected personal loaded config: %+v (%v)", loaded, err)
	}
	teamPath := filepath.Join(repo, "rtam.yaml")
	teamCfg := "schema_version: 1\nstack: go\nservice:\n  type: cli\n  exposed_surfaces: [none]\ntest_paths: ['**/*_test.go']\n"
	if err := os.WriteFile(teamPath, []byte(teamCfg), 0o644); err != nil {
		t.Fatal(err)
	}
	loadedTeam, err := config.DiscoverAndLoad(repo, "", repo)
	if err != nil || loadedTeam.ConfigPath != teamPath || loadedTeam.Config.Stack != "go" {
		t.Fatalf("expected team config priority (%s, go), got %+v (%v)", teamPath, loadedTeam, err)
	}
}

func assertZeroThresholdsAndNoEligibleMutants(t *testing.T) {
	t.Helper()
	zeroRaw := []byte("schema_version: 1\nstack: python\nservice:\n  type: cli\n  exposed_surfaces: [none]\ntest_paths: ['tests/**']\nquality:\n  diff_coverage:\n    min_line_percent: 0\n  duplication:\n    max_diff_percent: 0\nmutation:\n  min_efficacy_percent: 0\n")
	zcfg, err := config.ParseAndValidate(zeroRaw)
	if err != nil {
		t.Fatalf("ParseAndValidate explicit zero thresholds: %v", err)
	}
	if zcfg.Quality.DiffCoverage.MinLinePercent != 0 || zcfg.Quality.Duplication.MaxDiffPercent != 0 || zcfg.Mutation.MinEfficacyPercent != 0 {
		t.Fatalf("expected explicit 0 thresholds preserved, got cov=%v dup=%v mut=%v",
			zcfg.Quality.DiffCoverage.MinLinePercent, zcfg.Quality.Duplication.MaxDiffPercent, zcfg.Mutation.MinEfficacyPercent)
	}
	ev, err := BuildEvidence(EvidenceInput{
		State: &state.RunState{
			RunID:       "r1",
			BaseSHA:     "1234567",
			Tier:        2,
			GateResults: map[string]string{"mutation": "NO_ELIGIBLE_MUTANTS", "verify_full": "PASS"},
		},
		Authority: "LOCAL_INFORMATIVE", CommitSHA: "abcdef1", RTAMVersion: "1.0.0",
	})
	if err != nil || ev.GateResults["mutation"] != "NO_ELIGIBLE_MUTANTS" {
		t.Fatalf("expected NO_ELIGIBLE_MUTANTS valid in BuildEvidence, got err=%v ev=%+v", err, ev)
	}
}
