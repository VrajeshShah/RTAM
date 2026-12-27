package runtime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
)

func installFakeRuntimeBin(t *testing.T, dir, name, script string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestDetectContainerEnvAndAuthSeed(t *testing.T) {
	ctx := context.Background()
	binDir := t.TempDir()
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	t.Setenv("RTAM_CONTAINER_RUNTIME", "")
	t.Setenv("DOCKER_HOST", "")

	installFakeRuntimeBin(t, binDir, "podman", `
case "$1:$2" in
  machine:inspect) echo '[{"Running":true,"ConnectionInfo":{"PodmanSocket":{"Path":"/tmp/podman.sock"}}}]';;
  *) exit 0;;
esac`)
	env, err := DetectContainerEnv(ctx)
	if err != nil || !strings.Contains(env.Binary, "podman") || !env.Rootless {
		t.Fatalf("DetectContainerEnv unexpected: %+v %v", env, err)
	}
	subEnv := env.SubprocessEnv()
	if !strings.Contains(strings.Join(subEnv, "\n"), "TESTCONTAINERS_RYUK_DISABLED=true") {
		t.Fatalf("expected TESTCONTAINERS_RYUK_DISABLED in %v", subEnv)
	}

	svcDir := t.TempDir()
	cfgOK := &config.RepoConfig{DAST: config.DASTConfig{AuthSeedCmd: `echo '{"headers":{"Authorization":"Bearer tok123"},"cookies":{"s":"c1"}}'`}}
	seed, err := ExecuteAuthSeed(ctx, env, svcDir, "r1", "net1", cfgOK)
	if err != nil || seed.Headers["Authorization"] != "Bearer tok123" || len(seed.ExtractSecretValues()) != 2 {
		t.Fatalf("ExecuteAuthSeed valid failed: %+v %v", seed, err)
	}

	cfgInNet := &config.RepoConfig{GateImages: config.GateImagesConfig{DAST: "img:1"}, DAST: config.DASTConfig{AuthSeedCmd: "seed", AuthSeedInNetwork: true}}
	if _, err := ExecuteAuthSeed(ctx, env, svcDir, "r1", "net1", cfgInNet); err == nil {
		t.Fatal("expected invalid JSON stdout from fake podman")
	}
	cfgFail := &config.RepoConfig{DAST: config.DASTConfig{AuthSeedCmd: "exit 2"}}
	if _, err := ExecuteAuthSeed(ctx, env, svcDir, "r1", "net1", cfgFail); err == nil {
		t.Fatal("expected DAST_AUTH_SEED_FAILED on exit 2")
	}
}

func TestRunTieredDASTComposeAndDockerfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("RTAM_HOME", t.TempDir())
	binDir := t.TempDir()
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	t.Setenv("RTAM_CONTAINER_RUNTIME", "docker")

	installFakeRuntimeBin(t, binDir, "docker", `
case "$1" in
  compose)
    shift
    case "$*" in
      *"config --format json"*) echo '{"services":{"app":{"image":"app:1","volumes":["cache:/var/cache"]}},"volumes":{"cache":{}}}' ;;
      *) exit 0 ;;
    esac ;;
  ps) echo "" ;;
  *) exit 0 ;;
esac`)

	repo := t.TempDir()
	runDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "openapi.yaml"), []byte("openapi: 3.0.3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "docker-compose.yaml"), []byte("services: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := &config.RepoConfig{
		GateImages: config.GateImagesConfig{DAST: "ghcr.io/vrajeshshah/rtam-gates-dast:1.4.0"},
		Service:    config.ServiceConfig{Type: "http-api", ExposedSurfaces: []string{"http"}},
		Contracts:  config.ContractsConfig{OpenAPI: "openapi.yaml"},
		DAST: config.DASTConfig{
			ComposeFile:           "docker-compose.yaml",
			HealthURL:             "http://app:8080/health",
			StartupTimeoutSeconds: 2,
			AuthSeedCmd:           `echo '{"headers":{"X-Api-Key":"k999"}}'`,
		},
	}

	// Tier 0 and local Tier 1 skip.
	if out, err := RunTieredDAST(ctx, DASTContext{Config: cfg, Tier: 0}); err != nil || out.Status != "SKIPPED" {
		t.Fatalf("expected Tier 0 SKIPPED, got %+v %v", out, err)
	}
	if out, err := RunTieredDAST(ctx, DASTContext{Config: cfg, Tier: 1, CIMode: false}); err != nil || out.Status != "SKIPPED" {
		t.Fatalf("expected local Tier 1 SKIPPED, got %+v %v", out, err)
	}

	// Tier 2 Compose end-to-end with fake docker.
	out, err := RunTieredDAST(ctx, DASTContext{
		RepoRoot: repo, ServiceDir: repo, RunDir: runDir, RunID: "dast1", Tier: 2, Config: cfg,
	})
	if err != nil || out.Status != "PASS" {
		t.Fatalf("RunTieredDAST compose failed: %+v %v", out, err)
	}

	// Dockerfile mode + Nuclei finding triggers DAST_NUCLEI_FINDINGS (and assigns stable --network-alias app).
	dfArgsFile := filepath.Join(t.TempDir(), "docker-args.log")
	installFakeRuntimeBin(t, binDir, "docker", `
printf '%s\n' "$*" >> "`+dfArgsFile+`"
case "$*" in
  *"nuclei"*) echo '{"template-id":"rtam-authz-bypass","matched-at":"http://app/admin"}' ;;
  *) exit 0 ;;
esac`)
	cfgDF := &config.RepoConfig{
		GateImages: config.GateImagesConfig{DAST: "ghcr.io/vrajeshshah/rtam-gates-dast:1.4.0"},
		Service:    config.ServiceConfig{Type: "http-api", ExposedSurfaces: []string{"http"}},
		DAST:       config.DASTConfig{Dockerfile: "Dockerfile", BuildContext: ".", HealthURL: "http://app:8080/health"},
	}
	if _, err := RunTieredDAST(ctx, DASTContext{
		RepoRoot: repo, ServiceDir: repo, RunDir: runDir, RunID: "dast2", Tier: 2, Config: cfgDF,
	}); err == nil || !strings.Contains(err.Error(), "DAST_NUCLEI_FAIL") {
		t.Fatalf("expected DAST_NUCLEI_FAIL, got %v", err)
	}
	loggedArgs, rerr := os.ReadFile(dfArgsFile)
	if rerr != nil {
		t.Fatalf("read docker args log: %v", rerr)
	}
	if !strings.Contains(string(loggedArgs), "--network-alias app") {
		t.Fatalf("expected --network-alias app in dockerfile run args, got:\n%s", string(loggedArgs))
	}
	if !strings.Contains(string(loggedArgs), ":/zap/wrk:rw") {
		t.Fatalf("expected /zap/wrk:rw mount in ZAP run args, got:\n%s", string(loggedArgs))
	}

	// Cover resolveZAPRulesArg (opt/rtam, host file, fallback), pollInNetworkHealth timeout, exitCodeFromErr, empty surface.
	if out, err := RunTieredDAST(ctx, DASTContext{Config: &config.RepoConfig{Service: config.ServiceConfig{ExposedSurfaces: []string{}}}, Tier: 2}); err != nil || out.Status != "NOT_APPLICABLE" {
		t.Fatalf("expected NOT_APPLICABLE for empty surfaces, got %+v %v", out, err)
	}
	zapRules := filepath.Join(repo, "custom.conf")
	_ = os.WriteFile(zapRules, []byte("10010 WARN\n"), 0o644)
	var zArgs []string
	if got := resolveZAPRulesArg(&ContainerEnv{}, DASTContext{ServiceDir: repo, Config: &config.RepoConfig{DAST: config.DASTConfig{ZapRules: "/opt/rtam/zap.conf"}}}, &zArgs); got != "/opt/rtam/zap.conf" {
		t.Fatalf("unexpected /opt/rtam zap rules: %q", got)
	}
	if got := resolveZAPRulesArg(&ContainerEnv{}, DASTContext{ServiceDir: repo, Config: &config.RepoConfig{DAST: config.DASTConfig{ZapRules: "custom.conf"}}}, &zArgs); got != "/zap-rules.conf" {
		t.Fatalf("expected mounted /zap-rules.conf, got %q", got)
	}
	if got := resolveZAPRulesArg(&ContainerEnv{}, DASTContext{ServiceDir: repo, Config: &config.RepoConfig{DAST: config.DASTConfig{ZapRules: "missing.conf"}}}, &zArgs); got != "missing.conf" {
		t.Fatalf("expected fallback zap rules, got %q", got)
	}
	installFakeRuntimeBin(t, binDir, "docker", "exit 1")
	if err := pollInNetworkHealth(ctx, &ContainerEnv{Binary: filepath.Join(binDir, "docker")}, DASTContext{
		RunID: "to1", Config: &config.RepoConfig{GateImages: config.GateImagesConfig{DAST: "img:1"}, DAST: config.DASTConfig{HealthURL: "http://app/h", StartupTimeoutSeconds: 0}},
	}, "net1"); err == nil || !strings.Contains(err.Error(), "DAST_HEALTH_TIMEOUT") {
		t.Fatalf("expected DAST_HEALTH_TIMEOUT, got %v", err)
	}
	if ec := exitCodeFromErr(nil); ec != 0 {
		t.Fatalf("expected 0, got %d", ec)
	}
	if ec := exitCodeFromErr(os.ErrInvalid); ec != 3 {
		t.Fatalf("expected 3 for non-ExitError, got %d", ec)
	}
	var dummy []string
	_ = dummy

	// Cover CleanupRunResources with labeled containers/networks/volumes + compose down + CreateIsolatedNetwork error.
	installFakeRuntimeBin(t, binDir, "docker", `
case "$1" in
  ps|network|volume)
    case "$*" in
      *--filter*) echo "id1" ;;
      *create*) echo "net-err"; exit 1 ;;
      *) exit 0 ;;
    esac ;;
  *) exit 0 ;;
esac`)
	fakeEnv := &ContainerEnv{Binary: filepath.Join(binDir, "docker")}
	if _, err := CreateIsolatedNetwork(ctx, fakeEnv, "failnet"); err == nil {
		t.Fatal("expected network create failure")
	}
	tmpComp := filepath.Join(t.TempDir(), "dast-resolved.yaml")
	_ = os.WriteFile(tmpComp, []byte("services: {}\n"), 0o600)
	CleanupRunResources(ctx, fakeEnv, "r99", tmpComp)
	CleanupRunResources(ctx, nil, "r99", "")
	stopTrap := RegisterSignalCleanup(fakeEnv, "r99", nil)
	stopTrap()
	if err := runZAPScan(ctx, &ContainerEnv{Binary: filepath.Join(binDir, "docker")}, DASTContext{
		RunDir: t.TempDir(), RunID: "z1", Tier: 1,
		Config: &config.RepoConfig{GateImages: config.GateImagesConfig{DAST: "img:1"}, DAST: config.DASTConfig{HealthURL: "http://app/h"}},
	}, "net1", &AuthSeedPayload{}, &DASTOutcome{}); err != nil {
		t.Fatalf("expected runZAPScan pass with fake docker exit 0, got %v", err)
	}
	installFakeRuntimeBin(t, binDir, "docker", "exit 2")
	if err := runZAPScan(ctx, &ContainerEnv{Binary: filepath.Join(binDir, "docker")}, DASTContext{
		RunDir: t.TempDir(), RunID: "z2", Tier: 1,
		Config: &config.RepoConfig{GateImages: config.GateImagesConfig{DAST: "img:1"}, DAST: config.DASTConfig{HealthURL: "http://app/h"}},
	}, "net1", &AuthSeedPayload{}, &DASTOutcome{}); err != nil {
		t.Fatalf("expected ZAP exit 2 WARN to not error, got %v", err)
	}
	installFakeRuntimeBin(t, binDir, "docker", "echo boom; exit 1")
	if err := runZAPScan(ctx, &ContainerEnv{Binary: filepath.Join(binDir, "docker")}, DASTContext{
		RunDir: t.TempDir(), RunID: "z3", Tier: 1,
		Config: &config.RepoConfig{GateImages: config.GateImagesConfig{DAST: "img:1"}, DAST: config.DASTConfig{HealthURL: "http://app/h"}},
	}, "net1", &AuthSeedPayload{}, &DASTOutcome{}); err == nil {
		t.Fatal("expected ZAP exit 1 error")
	}
	if err := runSchemathesisScan(ctx, &ContainerEnv{Binary: filepath.Join(binDir, "docker")}, DASTContext{
		ServiceDir: repo, RunDir: t.TempDir(), RunID: "s1",
		Config: &config.RepoConfig{GateImages: config.GateImagesConfig{DAST: "img:1"}, Contracts: config.ContractsConfig{OpenAPI: "openapi.yaml"}, DAST: config.DASTConfig{HealthURL: "http://app/h"}},
	}, "net1", &AuthSeedPayload{Headers: map[string]string{"Authorization": "Bearer secret"}}); err == nil {
		t.Fatal("expected Schemathesis exit 1 error")
	}
	if err := runNucleiScan(ctx, &ContainerEnv{Binary: filepath.Join(binDir, "docker")}, DASTContext{
		RunDir: t.TempDir(), RunID: "n1",
		Config: &config.RepoConfig{GateImages: config.GateImagesConfig{DAST: "img:1"}, DAST: config.DASTConfig{HealthURL: "http://app/h"}},
	}, "net1", &AuthSeedPayload{Headers: map[string]string{"Authorization": "Bearer secret"}}); err == nil {
		t.Fatal("expected Nuclei exit 1 error")
	}

	// Cover pollInNetworkHealth ctx cancellation + launchDASTTarget error propagation in RunTieredDAST.
	cCtx, cancel := context.WithCancel(ctx)
	cancel()
	if err := pollInNetworkHealth(cCtx, &ContainerEnv{Binary: filepath.Join(binDir, "docker")}, DASTContext{
		RunID: "cancel1", Config: &config.RepoConfig{GateImages: config.GateImagesConfig{DAST: "img:1"}, DAST: config.DASTConfig{HealthURL: "http://app/h", StartupTimeoutSeconds: 30}},
	}, "net1"); err == nil {
		t.Fatal("expected context canceled error")
	}
	installFakeRuntimeBin(t, binDir, "docker", `case "$1" in compose) exit 1;; *) exit 0;; esac`)
	if _, err := RunTieredDAST(ctx, DASTContext{
		RepoRoot: repo, ServiceDir: repo, RunDir: runDir, RunID: "dastfail", Tier: 2, Config: cfg,
	}); err == nil {
		t.Fatal("expected RunTieredDAST compose failure")
	}

	// Cover SanitizeComposeConfig invalid JSON / empty services / security rejections & buildZAPCommandSpec Tier 2.
	for _, bad := range []string{`{bad`, `{"services":{}}`, `{"services":{"a":{"image":"x","pid":"host"}}}`, `{"services":{"a":{"image":"x","ipc":"host"}}}`, `{"services":{"a":{"image":"x","ports":["80:80"]}}}`} {
		if _, err := SanitizeComposeConfig([]byte(bad), repo, "rb1"); err == nil {
			t.Fatalf("expected compose rejection for %s", bad)
		}
	}
	cfgZ := &config.RepoConfig{
		GateImages: config.GateImagesConfig{DAST: "img:1"},
		Contracts:  config.ContractsConfig{OpenAPI: "openapi.yaml"},
		DAST:       config.DASTConfig{HealthURL: "http://app:8080/h", ZapRules: "zap.conf"},
	}
	_, _, _, _, cleanZ, err := buildZAPCommandSpec(&ContainerEnv{}, DASTContext{ServiceDir: repo, RunDir: t.TempDir(), RunID: "zt2", Tier: 2, Config: cfgZ}, "net1", nil)
	if err != nil || len(cleanZ) != 1 {
		t.Fatalf("unexpected Tier 2 buildZAPCommandSpec: cleanup=%v err=%v", cleanZ, err)
	}
	if got := extractBaseURL("not-a-url"); got != "not-a-url" {
		t.Fatalf("extractBaseURL fallback mismatch: %q", got)
	}
}
