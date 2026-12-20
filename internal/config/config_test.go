package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigPathsAndGlobs(t *testing.T) {
	customHome := t.TempDir()
	t.Setenv("RTAM_HOME", customHome)
	h, err := RTAMHome()
	if err != nil || h != customHome {
		t.Fatalf("expected RTAMHome=%s, got %s %v", customHome, h, err)
	}

	if id := ComputeRepoID("/tmp/My Repo!"); !strings.HasPrefix(id, "my-repo-") {
		t.Fatalf("unexpected repo id %q", id)
	}
	if id := ComputeRepoID("/tmp/---"); !strings.HasPrefix(id, "repo-") {
		t.Fatalf("unexpected fallback repo id %q", id)
	}

	svcDir := filepath.Join(t.TempDir(), "svc")
	pPath, err := PersonalConfigPath(svcDir)
	if err != nil || !strings.HasPrefix(pPath, filepath.Join(customHome, "configs")) {
		t.Fatalf("unexpected personal path %s %v", pPath, err)
	}

	if rel, ok := StripServiceRelDir("./services/api/main.go", "services/api"); !ok || rel != "main.go" {
		t.Fatalf("unexpected StripServiceRelDir: %q %v", rel, ok)
	}
	if _, ok := StripServiceRelDir("other/main.go", "services/api"); ok {
		t.Fatal("expected outside path to fail StripServiceRelDir")
	}

	globs := ResolveAllowedRepoGlobs("services/api", []string{"src/**"}, []string{"docs/*.md"})
	if len(globs) != 2 || globs[0] != "services/api/src/**" || globs[1] != "docs/*.md" {
		t.Fatalf("unexpected resolved globs: %v", globs)
	}

	if !GlobMatch("internal/**/*.go", "internal/a/b/c.go") || GlobMatch("internal/*.go", "internal/a/b.go") {
		t.Fatal("unexpected GlobMatch result")
	}
	if !MatchesAny([]string{"*.md", "go.*"}, "go.mod") {
		t.Fatal("expected MatchesAny hit on go.mod")
	}
}

func TestDiscoverParseAndValidateSchemas(t *testing.T) {
	t.Setenv("RTAM_HOME", t.TempDir())
	repo := t.TempDir()
	svc := filepath.Join(repo, "services", "billing")
	sub := filepath.Join(svc, "pkg")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}

	validYAML := []byte("schema_version: 1\nstack: go\nservice:\n  type: http-api\n  exposed_surfaces: [\"http\"]\ntest_paths: [\"**/*_test.go\"]\n")
	if err := os.WriteFile(filepath.Join(svc, "rtam.yaml"), validYAML, 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := DiscoverAndLoad(sub, "", repo)
	if err != nil {
		t.Fatalf("DiscoverAndLoad: %v", err)
	}
	if loaded.ServiceRelDir != "services/billing" || len(loaded.Config.RiskTriggers.Tier2Keywords) == 0 {
		t.Fatalf("unexpected loaded config: %+v", loaded)
	}

	// Team config takes precedence over personal config; personal works alone when team removed.
	persPath, err := PersonalConfigPath(svc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(persPath), 0o755); err != nil {
		t.Fatal(err)
	}
	pyYAML := []byte("schema_version: 1\nstack: python\nservice:\n  type: worker\n  exposed_surfaces: [\"none\"]\ntest_paths: [\"tests/**\"]\n")
	if err := os.WriteFile(persPath, pyYAML, 0o644); err != nil {
		t.Fatal(err)
	}
	loaded2, err := DiscoverAndLoad(svc, "", repo)
	if err != nil || loaded2.Config.Stack != "go" {
		t.Fatalf("expected team config precedence, got %+v %v", loaded2, err)
	}
	_ = os.Remove(filepath.Join(svc, "rtam.yaml"))
	loadedPers, err := DiscoverAndLoad(svc, "", repo)
	if err != nil || loadedPers.Config.Stack != "python" {
		t.Fatalf("expected personal fallback, got %+v %v", loadedPers, err)
	}
	loadedOverride, err := DiscoverAndLoad(repo, svc, repo)
	if err != nil || loadedOverride.Config.Stack != "python" {
		t.Fatalf("expected rootOverride fallback to personal, got %+v %v", loadedOverride, err)
	}
	if _, err := DiscoverAndLoad(repo, "", repo); err == nil {
		t.Fatal("expected error when neither team nor personal config exists")
	}
	if _, err := DiscoverAndLoad(repo, filepath.Join(repo, "nope"), repo); err == nil {
		t.Fatal("expected error when rootOverride lacks config")
	}

	// Reject traversal and absolute paths in ParseAndValidate.
	badYAML := []byte("schema_version: 1\nstack: go\nservice:\n  type: cli\n  exposed_surfaces: [\"none\"]\nallowed_paths: [\"../outside\"]\ntest_paths: [\"**/*_test.go\"]\n")
	if _, err := ParseAndValidate(badYAML); err == nil {
		t.Fatal("expected traversal error in ParseAndValidate")
	}
	absYAML := []byte("schema_version: 1\nstack: go\nservice:\n  type: cli\n  exposed_surfaces: [\"none\"]\ninfra_paths: [\"/etc/passwd\"]\ntest_paths: [\"**/*_test.go\"]\n")
	if _, err := ParseAndValidate(absYAML); err == nil {
		t.Fatal("expected absolute path error in ParseAndValidate")
	}
	if _, err := ParseAndValidate([]byte("schema_version: [bad")); err == nil {
		t.Fatal("expected yaml parse error")
	}

	if err := ValidateValue("answers.schema.json", map[string]any{"schema_version": 1, "answers": []any{map[string]any{"id": "q1", "answer": "yes"}}}); err != nil {
		t.Fatalf("ValidateValue valid answers failed: %v", err)
	}
	if err := ValidateJSON("answers.schema.json", []byte(`{bad`)); err == nil {
		t.Fatal("expected invalid JSON error")
	}
	if err := ValidateJSON("missing.schema.json", []byte(`{}`)); err == nil {
		t.Fatal("expected missing schema error")
	}

	// Cover explicit nested zero thresholds, WorktreeCopyFiles -> ProtectedPaths default, and **/** GlobMatch.
	zeroCfg, err := ParseAndValidate([]byte("schema_version: 1\nstack: go\nservice:\n  type: cli\n  exposed_surfaces: [\"none\"]\nworktree_copy_files: [\".env.local\"]\ntest_paths: [\"**/*_test.go\"]\nquality:\n  diff_coverage:\n    min_line_percent: 0\n  duplication:\n    max_diff_percent: 0\nmutation:\n  min_efficacy_percent: 0\n"))
	if err != nil || len(zeroCfg.ProtectedPaths) != 1 || zeroCfg.Quality.DiffCoverage.MinLinePercent != 0 {
		t.Fatalf("unexpected zero/copy config: %+v %v", zeroCfg, err)
	}
	if !GlobMatch("a/**/**/b.go", "a/x/y/b.go") || GlobMatch("a/b/c.go", "a/b") {
		t.Fatal("unexpected nested ** GlobMatch")
	}
	if hasRawNestedKey(nil, "a") || hasRawNestedKey(map[string]any{"a": "scalar"}, "a", "b") {
		t.Fatal("hasRawNestedKey mismatch")
	}
	if _, err := DiscoverAndLoad(repo, "", repo); err == nil {
		t.Fatal("expected error without rtam.yaml")
	}
}
