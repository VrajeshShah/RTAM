package config

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalTuningBoundsSaveApplyAndCIMode(t *testing.T) {
	ctx := context.Background()
	t.Setenv("RTAM_HOME", t.TempDir())
	repo := t.TempDir()

	// Out-of-bounds values must be rejected.
	for name, bad := range map[string]LocalTuning{
		"scanner_high":  {DASTScannerTimeoutSeconds: 901},
		"scanner_low":   {DASTScannerTimeoutSeconds: 30},
		"startup_high":  {DASTStartupTimeoutSeconds: 181},
		"memory_bad":    {DASTScannerMemory: "8g"},
		"mutation_low":  {MutationCampaignTimeoutSeconds: 120},
		"mutation_high": {MutationCampaignTimeoutSeconds: 2000},
	} {
		if err := ValidateLocalTuning(bad); err == nil {
			t.Fatalf("%s: expected validation error for %+v", name, bad)
		}
	}

	path, err := SaveLocalTuning(ctx, repo, LocalTuning{
		DASTScannerTimeoutSeconds:      600,
		DASTStartupTimeoutSeconds:      120,
		DASTScannerMemory:              "2G",
		MutationCampaignTimeoutSeconds: 900,
	})
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 tuning.yaml, got %v %v", info, err)
	}

	// CI mode ignores tuning.yaml completely.
	ciCfg := &RepoConfig{
		DAST:     DASTConfig{ScannerTimeoutSeconds: 300, StartupTimeoutSeconds: 60, ScannerMemory: "1g"},
		Mutation: MutationConfig{CampaignTimeoutSeconds: 600},
	}
	if applied := ApplyLocalTuning(ctx, ciCfg, repo, true); len(applied) != 0 {
		t.Fatalf("expected CI mode to ignore tuning.yaml, got %v", applied)
	}
	if ciCfg.DAST.ScannerTimeoutSeconds != 300 || ciCfg.Mutation.CampaignTimeoutSeconds != 600 {
		t.Fatalf("expected CI config unchanged, got %+v", ciCfg)
	}

	// Local mode raises only values below tuning.yaml and never shrinks higher repo values.
	localCfg := &RepoConfig{
		DAST:     DASTConfig{ScannerTimeoutSeconds: 300, StartupTimeoutSeconds: 150, ScannerMemory: "1g"},
		Mutation: MutationConfig{CampaignTimeoutSeconds: 600},
	}
	applied := ApplyLocalTuning(ctx, localCfg, repo, false)
	if len(applied) != 3 {
		t.Fatalf("expected 3 applied overrides (startup already higher), got %v", applied)
	}
	if localCfg.DAST.ScannerTimeoutSeconds != 600 || localCfg.DAST.StartupTimeoutSeconds != 150 ||
		localCfg.DAST.ScannerMemory != "2g" || localCfg.Mutation.CampaignTimeoutSeconds != 900 {
		t.Fatalf("unexpected tuned config: %+v", localCfg)
	}
	if parseMemoryMB("bogus") != 0 || parseMemoryMB("8g") != 8192 || parseMemoryMB("4096m") != 4096 || parseMemoryMB("2GB") != 2048 || parseMemoryMB("512MB") != 512 {
		t.Fatal("unexpected parseMemoryMB results")
	}
	// Higher or unparseable non-empty repo memory must never be downgraded by tuning.yaml.
	highCfg := &RepoConfig{
		DAST:     DASTConfig{ScannerMemory: "8g", ScannerTimeoutSeconds: 600, StartupTimeoutSeconds: 120},
		Mutation: MutationConfig{CampaignTimeoutSeconds: 900},
	}
	if got := ApplyLocalTuning(ctx, highCfg, repo, false); highCfg.DAST.ScannerMemory != "8g" || len(got) != 0 {
		t.Fatalf("expected 8g preserved against 2g tuning, got %q %v", highCfg.DAST.ScannerMemory, got)
	}
	weirdCfg := &RepoConfig{
		DAST:     DASTConfig{ScannerMemory: "custom-mem", ScannerTimeoutSeconds: 600, StartupTimeoutSeconds: 120},
		Mutation: MutationConfig{CampaignTimeoutSeconds: 900},
	}
	if got := ApplyLocalTuning(ctx, weirdCfg, repo, false); weirdCfg.DAST.ScannerMemory != "custom-mem" || len(got) != 0 {
		t.Fatalf("expected unparseable non-empty memory preserved, got %q %v", weirdCfg.DAST.ScannerMemory, got)
	}
	unsetCfg := &RepoConfig{
		DAST:     DASTConfig{ScannerMemory: "", ScannerTimeoutSeconds: 600, StartupTimeoutSeconds: 120},
		Mutation: MutationConfig{CampaignTimeoutSeconds: 900},
	}
	if got := ApplyLocalTuning(ctx, unsetCfg, repo, false); unsetCfg.DAST.ScannerMemory != "" || len(got) != 0 {
		t.Fatalf("expected unset memory not lowered/pinned to 2g default floor, got %q %v", unsetCfg.DAST.ScannerMemory, got)
	}
	// Missing file returns empty tuning cleanly; symlink tuning.yaml is rejected.
	if empty, _, err := LoadLocalTuning(ctx, t.TempDir()); err != nil || empty.DASTScannerTimeoutSeconds != 0 {
		t.Fatalf("expected empty tuning for missing file, got %+v %v", empty, err)
	}
	symRepo := t.TempDir()
	symPath, err := LocalTuningPath(ctx, symRepo)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(symPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, symPath); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadLocalTuning(ctx, symRepo); err == nil {
		t.Fatal("expected symlink tuning.yaml to be rejected")
	}
	if _, err := SaveLocalTuning(ctx, t.TempDir(), LocalTuning{DASTScannerMemory: "99g"}); err == nil {
		t.Fatal("expected SaveLocalTuning to reject invalid memory")
	}
	badRepo := t.TempDir()
	badPath, err := LocalTuningPath(ctx, badRepo)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(badPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badPath, []byte(":::bad-yaml"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadLocalTuning(ctx, badRepo); err == nil {
		t.Fatal("expected LoadLocalTuning error on invalid yaml")
	}
	if err := os.WriteFile(badPath, []byte("dast_scanner_timeout_seconds: 9999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadLocalTuning(ctx, badRepo); err == nil {
		t.Fatal("expected LoadLocalTuning error on out-of-range value")
	}
	if got := ApplyLocalTuning(ctx, localCfg, badRepo, false); len(got) != 0 {
		t.Fatalf("expected invalid tuning.yaml ignored in ApplyLocalTuning, got %v", got)
	}

	// AutoBumpTimeout raises dast/mutation timeouts by bounded +300s steps and respects caps.
	bumpRepo := t.TempDir()
	b1, ok := AutoBumpTimeout(ctx, bumpRepo, "dast", &RepoConfig{DAST: DASTConfig{ScannerTimeoutSeconds: 300}})
	if !ok || b1 != "dast.scanner_timeout_seconds=600" {
		t.Fatalf("expected dast bump to 600, got %q ok=%v", b1, ok)
	}
	b2, ok := AutoBumpTimeout(ctx, bumpRepo, "mutation", &RepoConfig{Mutation: MutationConfig{CampaignTimeoutSeconds: 1300}})
	if !ok || b2 != "mutation.campaign_timeout_seconds=1500" {
		t.Fatalf("expected mutation bump capped at 1500, got %q ok=%v", b2, ok)
	}
	if _, ok := AutoBumpTimeout(ctx, bumpRepo, "mutation", &RepoConfig{Mutation: MutationConfig{CampaignTimeoutSeconds: 1500}}); ok {
		t.Fatal("expected no bump when already at hard cap")
	}
	if _, ok := AutoBumpTimeout(ctx, bumpRepo, "unknown", nil); ok {
		t.Fatal("expected no bump for unknown kind")
	}
	if _, ok := AutoBumpTimeout(ctx, "", "dast", nil); ok {
		t.Fatal("expected no bump for empty repoRoot")
	}
	if _, ok := AutoBumpTimeout(ctx, bumpRepo, "dast", &RepoConfig{DAST: DASTConfig{ScannerTimeoutSeconds: 900}}); ok {
		t.Fatal("expected no bump when dast already at hard cap")
	}
	if rem := FormatCITuningReminder(ctx, bumpRepo); !strings.Contains(rem, "ignored in --ci") || !strings.Contains(rem, "dast.scanner_timeout_seconds=600") {
		t.Fatalf("unexpected CI tuning reminder: %q", rem)
	}
	if rem := FormatCITuningReminder(ctx, t.TempDir()); rem != "" {
		t.Fatalf("expected empty reminder without tuning.yaml, got %q", rem)
	}
}
