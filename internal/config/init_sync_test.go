package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestDetectExcludedBuildDirsAndMergeExistingYAML(t *testing.T) {
	repo := t.TempDir()
	mustWrite(t, repo+"/go.mod", "module example.com/app\n")
	mustWrite(t, repo+"/frontend/package.json", `{"name":"web"}`)
	mustWrite(t, repo+"/frontend/svelte.config.js", "export default {};\n")
	mustWrite(t, repo+"/frontend/vite.config.ts", "export default {};\n")
	mustWrite(t, repo+"/frontend/node_modules/pkg/index.js", "module.exports = {};\n")
	mustWrite(t, repo+"/frontend/.svelte-kit/generated/root.svelte", "<slot/>")
	mustWrite(t, repo+"/frontend/build/index.html", "<html></html>")
	mustWrite(t, repo+"/web/next.config.mjs", "export default {};\n")

	dirs := DetectExcludedBuildDirs(repo, "go")
	for _, want := range []string{
		"bin", "dist", ".gocache",
		"frontend/node_modules", "frontend/.svelte-kit", "frontend/build", "frontend/dist",
		"web/.next",
	} {
		if !slices.Contains(dirs, want) {
			t.Fatalf("expected %q in detected dirs %v", want, dirs)
		}
	}

	existing := []byte(`schema_version: 1
stack: go
owners: ["@my-team"]
gate_image: "ghcr.io/org/rtam-gates@sha256:REPLACE_WITH_PINNED_DIGEST"
service:
  type: cli
  exposed_surfaces: ["none"]
test_paths: ["**/*_test.go"]
# custom comment kept
quality:
  diff_coverage:
    min_line_percent: 90
manifest:
  excluded_build_dirs: ["bin"]
`)
	merged, changes, err := MergeExistingConfigYAML(existing, dirs)
	if err != nil {
		t.Fatalf("MergeExistingConfigYAML: %v", err)
	}
	if len(changes) != 2 {
		t.Fatalf("expected 2 changes (excluded_build_dirs + legacy gate_image), got %v", changes)
	}
	out := string(merged)
	if !strings.Contains(out, "# custom comment kept") {
		t.Fatalf("expected comment preserved:\n%s", out)
	}
	if !strings.Contains(out, "min_line_percent: 90") {
		t.Fatalf("expected custom threshold preserved:\n%s", out)
	}
	if strings.Contains(out, "REPLACE_WITH_PINNED_DIGEST") {
		t.Fatalf("expected placeholder gate_image removed:\n%s", out)
	}
	parsed, err := ParseAndValidate(merged)
	if err != nil {
		t.Fatalf("merged config invalid: %v", err)
	}
	if !slices.Contains(parsed.Manifest.ExcludedBuildDirs, "frontend/node_modules") ||
		!slices.Contains(parsed.Manifest.ExcludedBuildDirs, "frontend/.svelte-kit") {
		t.Fatalf("expected frontend dirs in parsed config: %v", parsed.Manifest.ExcludedBuildDirs)
	}
	if len(DetectPolicyDowngrades(parsed, parsed)) != 0 {
		t.Fatalf("expected no downgrade issues")
	}

	// Re-running with same dirs should be a no-op.
	_, again, err := MergeExistingConfigYAML(merged, dirs)
	if err != nil || len(again) != 0 {
		t.Fatalf("expected idempotent no-op, got changes=%v err=%v", again, err)
	}

	// Legacy single gate_image is rejected cleanly without fallback; MergeExistingConfigYAML removes it.
	if _, err := ParseAndValidate(existing); err == nil {
		t.Fatal("expected legacy single gate_image to be rejected by schema")
	}
	if issues := DetectPolicyDowngrades(parsed, parsed); len(issues) != 0 {
		t.Fatalf("expected additive init update not to be flagged as downgrade, got %v", issues)
	}
}

func TestUpdateServiceProfilePreservesDASTFieldsAndASTIgnoresStrings(t *testing.T) {
	raw := []byte(`schema_version: 1
stack: typescript
service:
  type: cli
  exposed_surfaces: ["none"]
test_paths: ["**/*.test.ts"]
dast:
  startup_timeout_seconds: 60
  zap_rules: "/opt/rtam/zap-rules.conf"
  health_url: "http://app:8787/api/health"
  dockerfile: "Dockerfile.dast"
`)
	updated, changed, err := UpdateServiceProfileInYAML(raw, ServiceProfile{Type: "http-api", ExposedSurfaces: []string{"http"}})
	if err != nil || !changed {
		t.Fatalf("UpdateServiceProfileInYAML failed: changed=%v err=%v", changed, err)
	}
	out := string(updated)
	for _, mustKeep := range []string{`health_url: "http://app:8787/api/health"`, `dockerfile: "Dockerfile.dast"`, `type: http-api`} {
		if !strings.Contains(out, mustKeep) {
			t.Fatalf("expected %q preserved in:\n%s", mustKeep, out)
		}
	}

	dir := t.TempDir()
	fakeGo := filepath.Join(dir, "detect.go")
	if err := os.WriteFile(fakeGo, []byte("package main\nvar _ = \"http.ListenAndServe\"\n// &http.Server{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if fileHasGoHTTPServer(fakeGo) {
		t.Fatal("string literals and comments must not trigger http-api detection")
	}
	realGo := filepath.Join(dir, "srv.go")
	if err := os.WriteFile(realGo, []byte("package main\nimport \"net/http\"\nfunc main() { _ = http.ListenAndServe(\":8080\", nil) }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !fileHasGoHTTPServer(realGo) {
		t.Fatal("real http.ListenAndServe call must trigger http-api detection")
	}
}
