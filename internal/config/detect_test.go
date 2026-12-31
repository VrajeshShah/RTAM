package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDetectServiceProfileAndDowngrades(t *testing.T) {
	goAPI := t.TempDir()
	mustWrite(t, filepath.Join(goAPI, "go.mod"), "module x\nrequire github.com/gin-gonic/gin v1.10.0\n")
	if p := DetectServiceProfile(goAPI, "go"); p.Type != "http-api" || strings.Join(p.ExposedSurfaces, ",") != "http" {
		t.Fatalf("unexpected go API profile: %+v", p)
	}

	goCLI := t.TempDir()
	mustWrite(t, filepath.Join(goCLI, "go.mod"), "module x\n")
	mustWrite(t, filepath.Join(goCLI, "cmd", "app", "main.go"), "package main\nfunc main() {}\n")
	if p := DetectServiceProfile(goCLI, "go"); p.Type != "cli" || strings.Join(p.ExposedSurfaces, ",") != "none" {
		t.Fatalf("unexpected go CLI profile: %+v", p)
	}

	goGRPC := t.TempDir()
	mustWrite(t, filepath.Join(goGRPC, "go.mod"), "module x\nrequire google.golang.org/grpc v1.70.0\n")
	if p := DetectServiceProfile(goGRPC, "go"); p.Type != "grpc-api" || strings.Join(p.ExposedSurfaces, ",") != "grpc" {
		t.Fatalf("unexpected go gRPC profile: %+v", p)
	}

	pyAPI := t.TempDir()
	mustWrite(t, filepath.Join(pyAPI, "pyproject.toml"), "[project]\ndependencies = [\"fastapi\"]\n")
	if p := DetectServiceProfile(pyAPI, "python"); p.Type != "http-api" {
		t.Fatalf("unexpected python API profile: %+v", p)
	}

	csAPI := t.TempDir()
	mustWrite(t, filepath.Join(csAPI, "Api.csproj"), "<Project Sdk=\"Microsoft.NET.Sdk.Web\"></Project>")
	if p := DetectServiceProfile(csAPI, "dotnet"); p.Type != "http-api" {
		t.Fatalf("unexpected dotnet API profile: %+v", p)
	}

	javaAPI := t.TempDir()
	mustWrite(t, filepath.Join(javaAPI, "pom.xml"), "<dependency>spring-boot-starter-web</dependency>")
	if p := DetectServiceProfile(javaAPI, "java"); p.Type != "http-api" || p.NeedsConfirmation {
		t.Fatalf("unexpected java API profile: %+v", p)
	}

	tsAPI := t.TempDir()
	mustWrite(t, filepath.Join(tsAPI, "package.json"), `{"dependencies":{"hono":"^4.7.0"}}`)
	if p := DetectServiceProfile(tsAPI, "typescript"); p.Type != "http-api" || p.NeedsConfirmation {
		t.Fatalf("unexpected typescript API profile: %+v", p)
	}

	unknownDir := t.TempDir()
	mustWrite(t, filepath.Join(unknownDir, "go.mod"), "module example.com/unknown\n")
	up := DetectServiceProfile(unknownDir, "go")
	if !up.NeedsConfirmation || up.Type != "http-api" || strings.Join(up.ExposedSurfaces, ",") != "http" {
		t.Fatalf("expected fail-closed NeedsConfirmation profile for unknown repo, got: %+v", up)
	}

	raw := ApplyServiceProfileToTemplate([]byte("schema_version: 1\nservice:\n  type: http-api\n  exposed_surfaces: [\"http\"]\n"), ServiceProfile{Type: "cli", ExposedSurfaces: []string{"none"}})
	if !strings.Contains(string(raw), "type: cli") || !strings.Contains(string(raw), `exposed_surfaces: ["none"]`) {
		t.Fatalf("unexpected rewritten template:\n%s", string(raw))
	}
	imgRaw := ApplyGateImagesToTemplate([]byte("schema_version: 1\n# gate_image: \"\"\n"), GateImagesConfig{Core: "ghcr.io/vrajeshshah/rtam-gates-core@sha256:abcdef"})
	if !strings.Contains(string(imgRaw), `core: "ghcr.io/vrajeshshah/rtam-gates-core@sha256:abcdef"`) {
		t.Fatalf("unexpected gate_images rewrite:\n%s", string(imgRaw))
	}
	omitRaw := ApplyGateImagesToTemplate([]byte("schema_version: 1\ngate_images:\n"), GateImagesConfig{})
	if !strings.Contains(string(omitRaw), "# gate_images:") {
		t.Fatalf("expected commented gate_images when unpinned:\n%s", string(omitRaw))
	}

	tOn, tOff := true, false
	base := &RepoConfig{
		Service:  ServiceConfig{Type: "http-api", ExposedSurfaces: []string{"http"}},
		DAST:     DASTConfig{HealthURL: "http://app:8080/health", ComposeFile: "compose.yaml"},
		Quality:  QualityConfig{DiffCoverage: DiffCoverageConfig{Enabled: &tOn, MinLinePercent: 80}, Duplication: DuplicationConfig{MaxCloneLines: 25, MaxDiffPercent: 5}, Complexity: ComplexityConfig{MaxCCN: 15, MaxNestingDepth: 4, MaxFunctionNLOC: 80, MaxParameters: 6}},
		Mutation: MutationConfig{MinEfficacyPercent: 80, MinMutantCoveragePercent: 70},
	}
	head := &RepoConfig{
		Service:  ServiceConfig{Type: "cli", ExposedSurfaces: []string{"none"}},
		Quality:  QualityConfig{DiffCoverage: DiffCoverageConfig{Enabled: &tOff, MinLinePercent: 50}, Duplication: DuplicationConfig{MaxCloneLines: 40, MaxDiffPercent: 15}, Complexity: ComplexityConfig{MaxCCN: 25, MaxNestingDepth: 6, MaxFunctionNLOC: 120, MaxParameters: 9}},
		Mutation: MutationConfig{MinEfficacyPercent: 40, MinMutantCoveragePercent: 30},
	}
	issues := DetectPolicyDowngrades(base, head)
	if len(issues) < 10 {
		t.Fatalf("expected >=10 downgrade issues, got %d: %v", len(issues), issues)
	}
	if len(DetectPolicyDowngrades(base, base)) != 0 {
		t.Fatalf("expected 0 downgrade issues on identical config")
	}

	markers, impacts := ServiceProfileGuidance("go")
	if len(markers) == 0 || len(impacts) != 5 {
		t.Fatalf("expected non-empty markers and 5 profile impacts, got markers=%v impacts=%v", markers, impacts)
	}
	for _, st := range []string{"python", "dotnet", "typescript", "java"} {
		ms, imps := ServiceProfileGuidance(st)
		if len(ms) == 0 || len(imps) != 5 {
			t.Fatalf("expected markers and 5 profile impacts for %s, got markers=%v impacts=%v", st, ms, imps)
		}
	}
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
