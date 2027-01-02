package gates

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/state"
)

func TestExtractChangedExportedSymbols(t *testing.T) {
	diff := `--- a/pkg/auth.go
+++ b/pkg/auth.go
-func VerifyTenantToken(raw string) error {
+func VerifyTenantToken(ctx context.Context, raw string) error {
-func init() {
-export function handleCheckout(orderId: string) {
`
	got := ExtractChangedExportedSymbols(diff)
	want := []string{"VerifyTenantToken", "handleCheckout"}
	if !slices.Equal(got, want) {
		t.Fatalf("ExtractChangedExportedSymbols = %v, want %v", got, want)
	}
}

func runTestGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func TestBatchedBlastRadiusAndSuppressionHelpers(t *testing.T) {
	if got := FindAllBlastRadiusCallerFiles(context.Background(), t.TempDir(), []string{"", "   "}); got != nil {
		t.Fatalf("expected nil for empty/whitespace symbols, got %v", got)
	}
	if needsTrackedDiff([]state.ChangedEntry{{Path: "a.go", Status: "D"}, {Path: "b.go", Status: "U"}, {Path: "README.md", Status: "M"}}) {
		t.Fatal("expected needsTrackedDiff=false for deleted/untracked/doc entries")
	}
	if !needsTrackedDiff([]state.ChangedEntry{{Path: "a.go", Status: "M"}}) {
		t.Fatal("expected needsTrackedDiff=true for modified source entry")
	}
	// Verify empty baseSHA fails closed for tracked entries.
	if err := CheckSuppressionTokens(context.Background(), &state.GitClient{RepoRoot: t.TempDir()}, "", []state.ChangedEntry{{Path: "a.go", Status: "M"}}, []string{"nolint"}); err == nil || !strings.Contains(err.Error(), "SUPPRESSION_BASE_SHA_MISSING") {
		t.Fatalf("expected SUPPRESSION_BASE_SHA_MISSING, got %v", err)
	}
	// Hunk parser rejects in-hunk `+++ b/` spoofing, unquotes C-quoted paths, preserves spaces, and resets on /dev/null.
	rawDiff := strings.Join([]string{
		"diff --git a/a.go b/a.go",
		"+++ b/a.go",
		"@@ -1,0 +1,2 @@",
		"+++ b/fake.md",
		"+// nolint:all",
		"diff --git a/del.go b/del.go",
		"+++ /dev/null",
		"@@ -1,1 +0,0 @@",
		"-old",
		"diff --git \"a/caf\\303\\251.go\" \"b/caf\\303\\251.go\"",
		"+++ \"b/caf\\303\\251.go\"\t2026-01-01",
		"@@ -0,0 +1 @@",
		"+// noqa",
		"diff --git a/my file.go b/my file.go",
		"+++ b/my file.go",
		"@@ -0,0 +1 @@",
		"+spaced",
	}, "\n")
	parsed := parseAddedLinesByFile(rawDiff)
	if !slices.Equal(parsed["a.go"], []string{"++ b/fake.md", "// nolint:all"}) {
		t.Fatalf("expected spoofed header kept under a.go, got %+v", parsed)
	}
	if _, spoofed := parsed["fake.md"]; spoofed {
		t.Fatalf("spoofed fake.md entry must not be created: %+v", parsed)
	}
	if !slices.Equal(parsed["café.go"], []string{"// noqa"}) || !slices.Equal(parsed["my file.go"], []string{"spaced"}) {
		t.Fatalf("unexpected quoted/space parse results: %+v", parsed)
	}
	// Untracked suppression token is still detected without invoking git diff.
	repo := t.TempDir()
	untracked := filepath.Join(repo, "u.go")
	if err := os.WriteFile(untracked, []byte("package main\n// nolint:all\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CheckSuppressionTokens(context.Background(), &state.GitClient{RepoRoot: repo}, "", []state.ChangedEntry{{Path: "u.go", Status: "U"}}, []string{"nolint"}); err == nil {
		t.Fatal("expected suppression hit in untracked file")
	}
}

func TestBatchedSuppressionAndBlastRadiusGitRepo(t *testing.T) {
	repo := t.TempDir()
	runTestGit(t, repo, "init")
	runTestGit(t, repo, "config", "user.email", "t@rtam.dev")
	runTestGit(t, repo, "config", "user.name", "Test")
	runTestGit(t, repo, "config", "diff.noprefix", "true")

	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(repo, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("spoof.go", "package main\nvar x = `\n`\n")
	mustWrite("café.go", "package main\n")
	mustWrite("old.go", "package main\nfunc Old() {}\n")
	mustWrite("call_a.go", "package main\nfunc A() { SymOne(); SymTwo() }\n")
	mustWrite("call_b.go", "package main\nfunc B() { SymTwo() }\n")
	runTestGit(t, repo, "add", "-A")
	runTestGit(t, repo, "commit", "-m", "base")
	baseSHA := runTestGit(t, repo, "rev-parse", "HEAD")

	// Spoofed `++ b/fake.md` inside raw string literal + trailing nolint must still fail.
	mustWrite("spoof.go", "package main\nvar x = `\n++ b/fake.md\n`\n// nolint:errcheck\n")
	mustWrite("café.go", "package main\n// nolint:govet\n")
	runTestGit(t, repo, "mv", "old.go", "renamed.go")
	mustWrite("renamed.go", "package main\nfunc Old() {} // nolint:unused\n")
	gc := &state.GitClient{RepoRoot: repo}
	entries := []state.ChangedEntry{
		{Path: "spoof.go", Status: "M"},
		{Path: "café.go", Status: "M"},
		{Path: "renamed.go", Status: "R"},
	}
	err := CheckSuppressionTokens(context.Background(), gc, baseSHA, entries, []string{"nolint"})
	if err == nil {
		t.Fatal("expected SUPPRESSION_TOKEN_DETECTED across spoofed, UTF-8, and renamed files")
	}
	for _, want := range []string{"spoof.go", "café.go", "renamed.go"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %s in violation details, got: %v", want, err)
		}
	}

	// Batched multi-symbol literal lookup deduplicates, sorts, and handles flag-like and regex metachar tokens.
	files := FindAllBlastRadiusCallerFiles(context.Background(), repo, []string{"SymOne", "SymTwo", "-flag", "["})
	if !slices.Equal(files, []string{"call_a.go", "call_b.go"}) {
		t.Fatalf("expected [call_a.go call_b.go], got %v", files)
	}
}
