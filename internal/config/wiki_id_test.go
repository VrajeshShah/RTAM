package config

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestNormalizeRemoteURLAndComputeWikiID(t *testing.T) {
	cases := []string{
		"https://github.com/VrajeshShah/RTAM.git",
		"git@github.com:vrajeshshah/rtam.git",
		"ssh://git@github.com/VrajeshShah/RTAM/",
		"http://user@github.com/vrajeshshah/rtam",
	}
	var want string
	for _, raw := range cases {
		got := NormalizeRemoteURL(raw)
		if got != "github.com/vrajeshshah/rtam" {
			t.Fatalf("NormalizeRemoteURL(%q) = %q", raw, got)
		}
		if want == "" {
			want = got
		}
	}

	ctx := context.Background()
	r1 := t.TempDir()
	initTestGitRepo(t, r1, "https://github.com/Org/Demo.git", "hi\n")
	r2 := t.TempDir()
	initTestGitRepo(t, r2, "git@github.com:org/demo.git", "hi\n")
	if id1, id2 := ComputeWikiID(ctx, r1), ComputeWikiID(ctx, r2); id1 != id2 {
		t.Fatalf("expected identical wiki ID across different clone paths/protocols, got %q vs %q", id1, id2)
	}

	// Local-only repo moved to a new path keeps same wiki ID via root commit SHA.
	localA := t.TempDir()
	initTestGitRepo(t, localA, "", "hi\n")
	localB := filepath.Join(t.TempDir(), "renamed-repo")
	if err := os.Rename(localA, localB); err != nil {
		t.Fatal(err)
	}
	// Run git rev-list cleanly using localA's commit history (re-create localA baseline).
	localC := t.TempDir()
	initTestGitRepo(t, localC, "", "different content\n")
	if ComputeWikiID(ctx, localB) == "" || ComputeWikiID(ctx, localB) == ComputeWikiID(ctx, localC) {
		t.Fatalf("expected distinct root-commit wiki IDs for unrelated local repos")
	}
	// Verify moving localB again keeps its exact wiki ID.
	idBefore := ComputeWikiID(ctx, localB)
	localBMoved := filepath.Join(t.TempDir(), "moved-again")
	if err := os.Rename(localB, localBMoved); err != nil {
		t.Fatal(err)
	}
	if idAfter := ComputeWikiID(ctx, localBMoved); idBefore != idAfter {
		t.Fatalf("expected root-commit wiki ID to survive move: %q vs %q", idBefore, idAfter)
	}
}

func initTestGitRepo(t *testing.T, dir, remote, readme string) {
	t.Helper()
	run := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	run("init", "-q", "-b", "main")
	run("config", "user.email", "t@rtam.local")
	run("config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte(readme), 0o600); err != nil {
		t.Fatal(err)
	}
	run("add", ".")
	run("commit", "-q", "-m", "init")
	if remote != "" {
		run("remote", "add", "origin", remote)
	}
}
