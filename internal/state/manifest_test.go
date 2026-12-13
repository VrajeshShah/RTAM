package state

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestManifestBoundariesAndSecurityPolicies(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	execCmd(t, dir, "git", "init")
	execCmd(t, dir, "git", "config", "user.email", "test@rtam.dev")
	execCmd(t, dir, "git", "config", "user.name", "RTAM Test")

	writeFile(t, filepath.Join(dir, ".gitignore"), "dist/\n.env.test\n")
	writeFile(t, filepath.Join(dir, "services", "api", "main.go"), "package main\n")
	writeFile(t, filepath.Join(dir, "other", "file.go"), "package other\n")
	execCmd(t, dir, "git", "add", "-A")
	execCmd(t, dir, "git", "commit", "-m", "base")

	gc, err := NewGitClient(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	base, _ := gc.RevParse(ctx, "HEAD")

	// 1. Out-of-scope edit and cross-boundary rename.
	writeFile(t, filepath.Join(dir, "other", "file.go"), "package other\n// edited\n")
	_, err = BuildSourceManifest(ctx, gc, "services/api", base, []string{"services/api/**"}, []string{".env.test"}, []string{"dist"})
	assertManifestCode(t, err, "OUT_OF_SCOPE_EDIT")
	execCmd(t, dir, "git", "checkout", "--", "other/file.go")

	// Cross-boundary rename from services/api -> other.
	execCmd(t, dir, "git", "mv", "services/api/main.go", "other/moved.go")
	_, err = BuildSourceManifest(ctx, gc, "services/api", base, []string{"services/api/**"}, []string{".env.test"}, []string{"dist"})
	assertManifestCode(t, err, "OUT_OF_SCOPE_EDIT")
	execCmd(t, dir, "git", "reset", "--hard", base)

	// 2. Ignored source file outside excluded_build_dirs -> IGNORED_SOURCE_FILE.
	writeFile(t, filepath.Join(dir, ".gitignore"), "dist/\n.env.test\n*.secret.go\n")
	execCmd(t, dir, "git", "add", ".gitignore")
	execCmd(t, dir, "git", "commit", "-m", "ignore secret go")
	base, _ = gc.RevParse(ctx, "HEAD")

	writeFile(t, filepath.Join(dir, "services", "api", "hidden.secret.go"), "package main\n")
	_, err = BuildSourceManifest(ctx, gc, "services/api", base, []string{"services/api/**"}, []string{".env.test"}, []string{"dist"})
	assertManifestCode(t, err, "IGNORED_SOURCE_FILE")
	_ = os.Remove(filepath.Join(dir, "services", "api", "hidden.secret.go"))

	// Excluded build dir (dist/) passes cleanly.
	writeFile(t, filepath.Join(dir, "services", "api", "dist", "app.bin"), "bin")
	if _, err := BuildSourceManifest(ctx, gc, "services/api", base, []string{"services/api/**"}, []string{".env.test"}, []string{"dist"}); err != nil {
		t.Fatalf("expected excluded_build_dirs to pass, got %v", err)
	}
	_ = os.RemoveAll(filepath.Join(dir, "services", "api", "dist"))

	// 3. Symlink escaping repo root -> SYMLINK_ESCAPE_DETECTED.
	outside := filepath.Join(t.TempDir(), "outside.txt")
	writeFile(t, outside, "secret")
	if err := os.Symlink(outside, filepath.Join(dir, "services", "api", "escape.txt")); err != nil {
		t.Fatal(err)
	}
	_, err = BuildSourceManifest(ctx, gc, "services/api", base, []string{"services/api/**"}, []string{".env.test"}, []string{"dist"})
	assertManifestCode(t, err, "SYMLINK_ESCAPE_DETECTED")
	_ = os.Remove(filepath.Join(dir, "services", "api", "escape.txt"))

	// 4. Protected file un-ignored -> PROTECTED_FILE_EXPOSED.
	writeFile(t, filepath.Join(dir, "services", "api", ".env.prod"), "KEY=123")
	_, err = BuildSourceManifest(ctx, gc, "services/api", base, []string{"services/api/**"}, []string{".env.prod"}, []string{"dist"})
	assertManifestCode(t, err, "PROTECTED_FILE_EXPOSED")
}

func assertManifestCode(t *testing.T, err error, want string) {
	t.Helper()
	var me *ManifestError
	if !errors.As(err, &me) || me.Code != want {
		t.Fatalf("expected ManifestError %s, got %v", want, err)
	}
}

func execCmd(t *testing.T, dir, name string, args ...string) {
	t.Helper()
	c := exec.Command(name, args...)
	c.Dir = dir
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, string(out))
	}
}

func writeFile(t *testing.T, p, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}
