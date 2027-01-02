package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDetectSmartExtrasAndAdditiveMerge(t *testing.T) {
	dir := t.TempDir()
	for _, rel := range []string{"docker-compose.yml", "contracts-index.json", "go.mod", "testdata/seed.db"} {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		body := "ok"
		if rel == "go.mod" {
			body = "module ex\nrequire modernc.org/sqlite v1.0.0\n"
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, rel := range []string{"queries", "tests/journeys"} {
		if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(rel)), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	extras := DetectSmartExtras(dir, "go")
	if extras.DASTComposeFile != "docker-compose.yml" || extras.ContractsIndexPath != "contracts-index.json" ||
		extras.SQLFixtureDB != "testdata/seed.db" || extras.SQLExplainQueriesDir != "queries" ||
		extras.UIJourneysDir != "tests/journeys" {
		t.Fatalf("unexpected detected extras: %+v", extras)
	}

	// Merge additively populates missing fields without overwriting existing user values.
	base := []byte("schema_version: 1\nstack: go\nservice:\n  type: http-api\n  exposed_surfaces: [\"http\"]\ntest_paths: [\"**/*_test.go\"]\ndast:\n  compose_file: custom-compose.yml\n")
	out, changes, err := MergeSmartExtrasYAML(base, extras)
	if err != nil {
		t.Fatal(err)
	}
	txt := string(out)
	if !strings.Contains(txt, "custom-compose.yml") {
		t.Fatalf("expected existing compose_file preserved, got:\n%s", txt)
	}
	for _, want := range []string{"contracts-index.json", "testdata/seed.db", "queries", "tests/journeys"} {
		if !strings.Contains(txt, want) {
			t.Fatalf("expected %q merged into YAML, got:\n%s", want, txt)
		}
	}
	if len(changes) != 4 {
		t.Fatalf("expected 4 additive changes (compose_file preserved), got %v", changes)
	}

	// Idempotent second run makes zero changes.
	if _, again, err := MergeSmartExtrasYAML(out, extras); err != nil || len(again) != 0 {
		t.Fatalf("expected idempotent merge, got changes=%v err=%v", again, err)
	}
	// Existing dast.dockerfile prevents adding competing dast.compose_file.
	dfYAML := []byte("schema_version: 1\nstack: go\nservice:\n  type: http-api\n  exposed_surfaces: [\"http\"]\ntest_paths: [\"**/*_test.go\"]\ndast:\n  dockerfile: Dockerfile\n")
	dfOut, _, err := MergeSmartExtrasYAML(dfYAML, SmartExtras{DASTComposeFile: "docker-compose.yml"})
	if err != nil || strings.Contains(string(dfOut), "compose_file") {
		t.Fatalf("expected compose_file skipped when dockerfile configured, got %q err=%v", dfOut, err)
	}

	// Worker / library fallback hints stay NeedsConfirmation=true.
	libDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(libDir, "helper.go"), []byte("package helper\nfunc Add(a, b int) int { return a + b }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p := DetectServiceProfile(libDir, "go"); p.Type != "library" || !p.NeedsConfirmation {
		t.Fatalf("expected library hint with NeedsConfirmation, got %+v", p)
	}
	wrkDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(wrkDir, "consumer.go"), []byte("package worker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p := DetectServiceProfile(wrkDir, "go"); p.Type != "worker" || !p.NeedsConfirmation {
		t.Fatalf("expected worker hint with NeedsConfirmation, got %+v", p)
	}
}
