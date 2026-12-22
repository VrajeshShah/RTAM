package policies

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMaterializeEffectivePolicies(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "eff-policies")
	if err := MaterializeEffective(dst, ""); err != nil {
		t.Fatalf("materialize without repoRoot: %v", err)
	}
	for _, f := range []string{"sql_migrations.rego", "k8s_terraform.rego", "dockerfile.rego", "licenses.rego"} {
		if _, err := os.Stat(filepath.Join(dst, f)); err != nil {
			t.Fatalf("expected embedded policy %s: %v", f, err)
		}
	}

	repo := t.TempDir()
	polDir := filepath.Join(repo, "policies")
	incDir := filepath.Join(polDir, "incident-rules")
	if err := os.MkdirAll(incDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(polDir, "licenses.rego"), []byte("package main\n# override\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(polDir, "licenses_test.rego"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(incDir, "custom.rego"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	dst2 := filepath.Join(t.TempDir(), "eff-repo")
	if err := MaterializeEffective(dst2, repo); err != nil {
		t.Fatalf("materialize with repoRoot: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dst2, "licenses.rego"))
	if err != nil || string(raw) != "package main\n# override\n" {
		t.Fatalf("expected override licenses.rego, got %q %v", string(raw), err)
	}
	if _, err := os.Stat(filepath.Join(dst2, "licenses_test.rego")); !os.IsNotExist(err) {
		t.Fatalf("expected *_test.rego skipped, got err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(dst2, "incident-custom.rego")); err != nil {
		t.Fatalf("expected incident-custom.rego materialized: %v", err)
	}
}
