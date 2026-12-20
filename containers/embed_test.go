package containers

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMaterializeOpenGrepRules(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "og-default")
	if err := MaterializeOpenGrepRules(dst, ""); err != nil {
		t.Fatalf("materialize without repoRoot: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst, "resilience.yaml")); err != nil {
		t.Fatalf("expected embedded resilience.yaml: %v", err)
	}

	repo := t.TempDir()
	customDir := filepath.Join(repo, ".rtam", "rules", "opengrep")
	if err := os.MkdirAll(customDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(customDir, "org.yml"), []byte("rules: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(customDir, "README.md"), []byte("ignore\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	dst2 := filepath.Join(t.TempDir(), "og-overlay")
	if err := MaterializeOpenGrepRules(dst2, repo); err != nil {
		t.Fatalf("materialize with overlay: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst2, "org.yml")); err != nil {
		t.Fatalf("expected org.yml overlay: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst2, "README.md")); !os.IsNotExist(err) {
		t.Fatalf("expected non-yaml file ignored, err=%v", err)
	}
}
