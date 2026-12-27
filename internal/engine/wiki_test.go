package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWikiAddReadLintAndCaps(t *testing.T) {
	ctx := context.Background()
	home := t.TempDir()
	repo := t.TempDir()
	t.Setenv("RTAM_HOME", home)
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	id, idx, err := ReadWikiIndex(ctx, repo)
	if err != nil || id == "" || idx != "" {
		t.Fatalf("expected empty index with stable id, got id=%q idx=%q err=%v", id, idx, err)
	}

	// Oversized entry rejected.
	longBody := strings.Repeat("word ", WikiMaxEntryWords+5)
	if _, err := AddWikiEntry(ctx, repo, "huge", "Too long", longBody, nil); err == nil {
		t.Fatal("expected word cap rejection")
	}

	// Valid entry succeeds and passes lint.
	notePath, err := AddWikiEntry(ctx, repo, "sqlite", "SQLite index rule", "SQLite has no CONCURRENTLY keyword.", []string{"app.go:1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(notePath); err != nil {
		t.Fatalf("expected note file created: %v", err)
	}
	if issues := LintWiki(ctx, repo); len(issues) != 0 {
		t.Fatalf("expected clean wiki lint, got %v", issues)
	}

	// Deleting cited file flags stale citation.
	if err := os.Remove(filepath.Join(repo, "app.go")); err != nil {
		t.Fatal(err)
	}
	issues := LintWiki(ctx, repo)
	if len(issues) != 1 || !strings.Contains(issues[0], "app.go") {
		t.Fatalf("expected stale citation issue for app.go, got %v", issues)
	}

	// Check index line/byte cap enforcement.
	_, dir, err := WikiDir(ctx, repo)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.md"), []byte(strings.Repeat("x", WikiMaxIndexBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := AddWikiEntry(ctx, repo, "cap", "Over cap", "Short.", nil); err == nil {
		t.Fatal("expected index byte cap rejection")
	}
}
