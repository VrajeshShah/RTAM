package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

func TestBuildLiveGateHooksRespectsUseStaticOnEmptyDiff(t *testing.T) {
	ctx := context.Background()
	repo := t.TempDir()
	runGitCmd(t, repo, "init")
	runGitCmd(t, repo, "config", "user.email", "test@rtam.dev")
	runGitCmd(t, repo, "config", "user.name", "RTAM Test")
	if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module demo\ngo 1.27.5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, repo, "add", "-A")
	runGitCmd(t, repo, "commit", "-m", "init")

	// Dirty untracked file in working tree should NOT be scanned when useStatic=true and staticEntries=nil.
	if err := os.WriteFile(filepath.Join(repo, "dirty.go"), []byte("package demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	gc, err := state.NewGitClient(ctx, repo)
	if err != nil {
		t.Fatal(err)
	}
	baseSHA, err := gc.RevParse(ctx, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	loaded := &config.LoadedConfig{
		Config: config.RepoConfig{
			SchemaVersion: 1,
			Stack:         "go",
			TestPaths:     []string{"**/*_test.go"},
		},
		ServiceDir:    repo,
		RepoRoot:      repo,
		ServiceRelDir: ".",
	}

	hooks := buildLiveGateHooks(liveHooksOptions{
		Git:          gc,
		Loaded:       loaded,
		BaseSHA:      baseSHA,
		AllowedGlobs: []string{"**"},
		UseStatic:    true,
	})
	// Because staticEntries is empty/nil and useStatic=true, RunSecretScan must short-circuit cleanly with zero errors.
	if err := hooks.RunSecretScan(ctx, filepath.Join(t.TempDir(), "gitleaks")); err != nil {
		t.Fatalf("expected empty static RunSecretScan to skip working tree and return nil, got %v", err)
	}

	if got := shortPrefix("abc", 8); got != "abc" {
		t.Fatalf("shortPrefix short string failed: %q", got)
	}
	if got := shortPrefix("1234567890", 8); got != "12345678" {
		t.Fatalf("shortPrefix truncate failed: %q", got)
	}
}

func runGitCmd(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}
