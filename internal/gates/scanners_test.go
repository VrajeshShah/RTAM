package gates

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/containers"
	"github.com/rtam-dev/rtam/policies"
)

func TestMaterializePoliciesAndOpenGrepRules(t *testing.T) {
	repo := t.TempDir()
	// Custom repo override + incident rule.
	if err := os.MkdirAll(filepath.Join(repo, "policies", "incident-rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "policies", "incident-rules", "org.rego"), []byte("package main\nimport rego.v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	polOut := filepath.Join(t.TempDir(), "pol")
	if err := policies.MaterializeEffective(polOut, repo); err != nil {
		t.Fatalf("MaterializeEffective: %v", err)
	}
	for _, want := range []string{"sql_migrations.rego", "k8s_terraform.rego", "licenses.rego", "incident-org.rego"} {
		data, err := os.ReadFile(filepath.Join(polOut, want))
		if err != nil {
			t.Fatalf("missing %s: %v", want, err)
		}
		if !strings.Contains(string(data), "import rego.v1") {
			t.Fatalf("%s missing valid rego.v1 import", want)
		}
	}

	ogOut := filepath.Join(t.TempDir(), "og")
	if err := containers.MaterializeOpenGrepRules(ogOut, repo); err != nil {
		t.Fatalf("MaterializeOpenGrepRules: %v", err)
	}
	resData, err := os.ReadFile(filepath.Join(ogOut, "resilience.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(resData), "SPDX-License-Identifier: MIT") || !strings.Contains(string(resData), "rtam-csharp-sync-over-async") {
		t.Fatalf("unexpected resilience.yaml contents")
	}
}

func TestDecodeMultiDocInfraYAML(t *testing.T) {
	multi := []byte("kind: Deployment\nmetadata:\n  name: a\n---\nkind: Service\nmetadata:\n  name: b\n")
	docs, err := decodeInfraDocuments(multi)
	if err != nil {
		t.Fatalf("decodeInfraDocuments: %v", err)
	}
	if len(docs) != 2 {
		t.Fatalf("want 2 docs, got %d", len(docs))
	}
}
