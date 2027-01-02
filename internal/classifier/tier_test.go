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
	if got := classifyRepoDiff(ctx, t, gc, base, cfg); got != 0 {
		t.Fatalf("expected Tier 0 for docs + new test, got %d", got)
	}

	// 2. Newly added test containing //go:build directive -> forces >= Tier 1.
	write(t, filepath.Join(dir, "new_test.go"), "//go:build integration\npackage demo\n")
	if got := classifyRepoDiff(ctx, t, gc, base, cfg); got < 1 {
		t.Fatalf("expected >= Tier 1 for directive in new test, got %d", got)
	}

	// 3. Modifying existing test -> forces >= Tier 1.
	dir2, gc2, base2 := initTestRepo(t)
	write(t, filepath.Join(dir2, "pkg_test.go"), "package demo\n// weakened\n")
	if got := classifyRepoDiff(ctx, t, gc2, base2, cfg); got < 1 {
		t.Fatalf("expected >= Tier 1 when modifying existing test, got %d", got)
	}

	// 4. Internal helper file -> never Tier 0.
	dir3, gc3, base3 := initTestRepo(t)
	write(t, filepath.Join(dir3, "internal", "helper.go"), "package internal\nfunc Help() {}\n")
	if got := classifyRepoDiff(ctx, t, gc3, base3, cfg); got < 1 {
		t.Fatalf("expected >= Tier 1 for helper.go, got %d", got)
	}

	assertProvisionalAndTargetPaths(t)
}

func classifyRepoDiff(ctx context.Context, t *testing.T, gc *state.GitClient, base string, cfg *config.RepoConfig) int {
	t.Helper()
	m, err := state.BuildSourceManifest(ctx, state.ManifestReq{
		Git: gc, ServiceRelDir: ".", BaseSHA: base, AllowedRepoGlobs: []string{"**"},
	})
	if err != nil {
		t.Fatal(err)
	}
	tier, err := ClassifyDiff(ctx, gc, base, ".", m.Entries, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return tier
}

func assertProvisionalAndTargetPaths(t *testing.T) {
	t.Helper()
	if got := EffectiveTier(0, 0, 2, 0); got != 2 {
		t.Fatalf("expected floor 2, got %d", got)
	}
	if got := EffectiveTier(5, 0, 0, 0); got != 2 {
		t.Fatalf("expected clamp to 2, got %d", got)
	}
	if rel := stripServiceRel("services/api/main.go", "services/api"); rel != "main.go" {
		t.Fatalf("stripServiceRel failed: %q", rel)
	}
	if rel := stripServiceRel("other/main.go", "services/api"); rel != "other/main.go" {
		t.Fatalf("expected stripServiceRel unchanged for outside path, got %q", rel)
	}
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
	if got := ClassifyTargetPaths(".", []string{"pkg/new_test.go", "README.md"}, 0, provCfg); got != 0 {
		t.Fatalf("expected Tier 0 preserved for test_paths target_files, got Tier %d", got)
	}
	if IsDocsOnly(".", nil, provCfg) {
		t.Fatalf("expected empty entries not to be docs-only")
	}
	if !IsDocsOnly(".", []state.ChangedEntry{{Path: "README.md", Status: "M"}, {Path: "docs/a.md", Status: "A"}}, provCfg) {
		t.Fatalf("expected markdown entries to be docs-only")
	}
	if IsDocsOnly(".", []state.ChangedEntry{{Path: "docs/a.md", OldPath: "internal/auth/token.go", Status: "R"}}, provCfg) {
		t.Fatalf("expected rename from Tier 2 auth file not to be docs-only")
	}
	if IsDocsOnly(".", []state.ChangedEntry{{Path: "README.md", Status: "M"}, {Path: "main.go", Status: "M"}}, provCfg) {
		t.Fatalf("expected mixed code+docs not to be docs-only")
	}
	if !HasSkillTemplateEntries(".", []state.ChangedEntry{{Path: "templates/skills/rtam/SKILL.md", Status: "M"}}) {
		t.Fatalf("expected templates/skills/ entry to be detected")
	}
	if HasSkillTemplateEntries(".", []state.ChangedEntry{{Path: "README.md", Status: "M"}}) {
		t.Fatalf("expected README.md not to match templates/skills/")
	}
	if IsDocsOnly(".", []state.ChangedEntry{{Path: "README.md", Status: "M"}}, nil) {
		t.Fatalf("expected nil cfg to fail closed")
	}
	if IsDocsOnly(".", []state.ChangedEntry{{Path: "docs/alias.md", Status: "T"}}, provCfg) {
		t.Fatalf("expected typechange not to be docs-only")
	}
	if IsDocsOnly(".", []state.ChangedEntry{{Path: "CMakeLists.txt", Status: "M"}}, provCfg) {
		t.Fatalf("expected CMakeLists.txt not to be docs-only")
	}
	if !IsDocsOnly("services/api", []state.ChangedEntry{{Path: "services/api/GUIDE.MD", Status: "M"}}, provCfg) {
		t.Fatalf("expected uppercase .MD under serviceRelDir to be docs-only")
	}
	if IsDocsOnly(".", []state.ChangedEntry{{Path: "run.sh", OldPath: "README.md", Status: "R"}}, provCfg) {
		t.Fatalf("expected doc-to-script rename not to be docs-only")
	}
	if !HasSkillTemplateEntries(".", []state.ChangedEntry{{Path: "docs/moved.md", OldPath: "./templates/./skills/rtam/SKILL.md", Status: "R"}}) {
		t.Fatalf("expected cleaned OldPath under templates/skills/ to be detected")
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
