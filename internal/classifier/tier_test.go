package classifier

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

func initTestRepo(t *testing.T) (string, *state.GitClient, string) {
	t.Helper()
	dir := t.TempDir()
	run(t, dir, "git", "init")
	run(t, dir, "git", "config", "user.email", "test@rtam.dev")
	run(t, dir, "git", "config", "user.name", "RTAM Test")

	write(t, filepath.Join(dir, "README.md"), "# demo\n")
	write(t, filepath.Join(dir, "pkg_test.go"), "package demo\nfunc TestExisting(t *testing.T) {}\n")
	write(t, filepath.Join(dir, "internal", "helper.go"), "package internal\n")
	run(t, dir, "git", "add", "-A")
	run(t, dir, "git", "commit", "-m", "init")

	ctx := context.Background()
	gc, err := state.NewGitClient(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	base, err := gc.RevParse(ctx, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	return dir, gc, base
}

func TestTier0StrictnessAndEscalation(t *testing.T) {
	ctx := context.Background()
	cfg := &config.RepoConfig{
		TestPaths: []string{"**/*_test.go", "tests/**"},
		RiskTriggers: config.RiskTriggersConfig{
			Tier2Paths:        []string{"internal/auth/**"},
			Tier2LOCThreshold: 400,
			Lockfiles:         []string{"go.mod"},
		},
	}

	// 1. Docs + newly added test file -> Tier 0.
	dir, gc, base := initTestRepo(t)
	write(t, filepath.Join(dir, "README.md"), "# updated\n")
	write(t, filepath.Join(dir, "new_test.go"), "package demo\nfunc TestNew(t *testing.T) {}\n")
	m, err := state.BuildSourceManifest(ctx, gc, ".", base, []string{"**"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	tier, err := ClassifyDiff(ctx, gc, base, ".", m.Entries, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if tier != 0 {
		t.Fatalf("expected Tier 0 for docs + new test, got %d", tier)
	}

	// 2. Newly added test containing //go:build directive -> forces >= Tier 1.
	write(t, filepath.Join(dir, "new_test.go"), "//go:build integration\npackage demo\n")
	m, _ = state.BuildSourceManifest(ctx, gc, ".", base, []string{"**"}, nil, nil)
	tier, _ = ClassifyDiff(ctx, gc, base, ".", m.Entries, cfg)
	if tier < 1 {
		t.Fatalf("expected >= Tier 1 for directive in new test, got %d", tier)
	}

	// 3. Modifying existing test -> forces >= Tier 1.
	dir2, gc2, base2 := initTestRepo(t)
	write(t, filepath.Join(dir2, "pkg_test.go"), "package demo\n// weakened\n")
	m2, _ := state.BuildSourceManifest(ctx, gc2, ".", base2, []string{"**"}, nil, nil)
	tier2, _ := ClassifyDiff(ctx, gc2, base2, ".", m2.Entries, cfg)
	if tier2 < 1 {
		t.Fatalf("expected >= Tier 1 when modifying existing test, got %d", tier2)
	}

	// 4. Internal helper file -> never Tier 0.
	dir3, gc3, base3 := initTestRepo(t)
	write(t, filepath.Join(dir3, "internal", "helper.go"), "package internal\nfunc Help() {}\n")
	m3, _ := state.BuildSourceManifest(ctx, gc3, ".", base3, []string{"**"}, nil, nil)
	tier3, _ := ClassifyDiff(ctx, gc3, base3, ".", m3.Entries, cfg)
	if tier3 < 1 {
		t.Fatalf("expected >= Tier 1 for helper.go, got %d", tier3)
	}

	// 5. EffectiveTier floor cannot downgrade below requested tier.
	if got := EffectiveTier(0, 0, 2, 0); got != 2 {
		t.Fatalf("expected floor 2, got %d", got)
	}

	// 6. Provisional word-boundary matching prevents substring false-positives ("author" != "auth").
	provCfg := &config.RepoConfig{
		TestPaths: []string{"**/*_test.go"},
		RiskTriggers: config.RiskTriggersConfig{
			Tier2Keywords: []string{"auth"},
			Tier2Paths:    []string{"internal/auth/**"},
		},
	}
	if got := ClassifyProvisional("add-author-bio", nil, provCfg); got != 1 {
		t.Fatalf("expected author slug not to trigger Tier 2 auth, got Tier %d", got)
	}
	if got := ClassifyProvisional("fix-auth-token", nil, provCfg); got != 2 {
		t.Fatalf("expected auth token slug to trigger Tier 2, got Tier %d", got)
	}

	// 7. ClassifyTargetPaths does not bump Tier 0 on test_paths.
	if got := ClassifyTargetPaths(".", []string{"pkg/new_test.go", "README.md"}, 0, provCfg); got != 0 {
		t.Fatalf("expected Tier 0 preserved for test_paths target_files, got Tier %d", got)
	}
}

func run(t *testing.T, dir, name string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s %v failed: %v\n%s", name, args, err, string(out))
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
