package runtime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
)

func TestDASTAttemptIDAndInfraDiagnostics(t *testing.T) {
	id1 := NewAttemptID("20261226-abcd")
	id2 := NewAttemptID("20261226-abcd")
	if id1 == id2 || !strings.HasPrefix(id1, "20261226-abcd-") || !strings.HasPrefix(id2, "20261226-abcd-") {
		t.Fatalf("expected unique attempt IDs with run prefix, got %q and %q", id1, id2)
	}

	err137 := gates.FormatContainerInfraError(
		gates.ContainerExecSpec{Tool: "schemathesis", Timeout: 300 * time.Second, Memory: "2g"},
		gates.ContainerExecResult{ExitCode: 137, OOMKilled: true, Elapsed: 4 * time.Second},
		"killed",
	)
	if !strings.Contains(err137.Error(), "DAST_INFRA_ERROR (schemathesis)") || !strings.Contains(err137.Error(), "oom_killed=true") || !strings.Contains(err137.Error(), "exit=137") {
		t.Fatalf("unexpected infra error: %v", err137)
	}
	errDefaultMem := gates.FormatContainerInfraError(
		gates.ContainerExecSpec{Tool: "zap", Timeout: time.Minute},
		gates.ContainerExecResult{ExitCode: 137, Elapsed: time.Second},
		"",
	)
	if !strings.Contains(errDefaultMem.Error(), "memory=default") {
		t.Fatalf("expected memory=default label, got: %v", errDefaultMem)
	}
	if scannerTimeout(nil) != 300*time.Second || scannerMemory(nil) != "" {
		t.Fatal("unexpected nil config scanner defaults")
	}

	if !isDockerInfraFailure(errors.New("err"), "Error: network rtam-net-abc not found") {
		t.Fatal("expected network not found to be classified as docker infra failure")
	}
	if !isDockerInfraFailure(errors.New("err"), "network rtam-net-abc already exists") {
		t.Fatal("expected network already exists to be classified as docker infra failure")
	}
}

func TestSchemathesisOOMInspection(t *testing.T) {
	svcDir := t.TempDir()
	specPath := filepath.Join(svcDir, "openapi.yaml")
	if err := os.WriteFile(specPath, []byte("openapi: 3.0.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeDocker := filepath.Join(t.TempDir(), "docker")
	script := `#!/bin/sh
case "$1" in
  inspect) echo "true 137 OOMKilled"; exit 0 ;;
  rm) exit 0 ;;
  run) echo "Killed in Stateful"; exit 137 ;;
esac
exit 0
`
	if err := os.WriteFile(fakeDocker, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := &config.RepoConfig{
		GateImages: config.GateImagesConfig{DAST: "example/rtam-gates-dast:1.4.0"},
		Contracts:  config.ContractsConfig{OpenAPI: "openapi.yaml"},
		DAST:       config.DASTConfig{HealthURL: "http://app:8787/health", ScannerMemory: "2g", ScannerTimeoutSeconds: 60},
	}
	err := runSchemathesisScan(context.Background(), &ContainerEnv{Binary: fakeDocker}, DASTContext{
		ServiceDir: svcDir, RunDir: t.TempDir(), RunID: "run1-abc", Tier: 2, Config: cfg,
	}, "rtam-net-run1-abc", nil)
	if err == nil || !strings.Contains(err.Error(), "DAST_INFRA_ERROR (schemathesis)") || !strings.Contains(err.Error(), "oom_killed=true") || !strings.Contains(err.Error(), "exit=137") {
		t.Fatalf("expected OOM diagnostic error, got: %v", err)
	}
	if err := runNucleiScan(context.Background(), &ContainerEnv{Binary: fakeDocker}, DASTContext{
		ServiceDir: svcDir, RunDir: t.TempDir(), RunID: "run1-nuc", Tier: 2, Config: cfg,
	}, "rtam-net-run1-nuc", nil); err == nil || !strings.Contains(err.Error(), "DAST_INFRA_ERROR (nuclei)") {
		t.Fatalf("expected nuclei infra diagnostic error, got: %v", err)
	}
}

func TestCleanupRunResourcesUsesListSubcommands(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls.log")
	fakeDocker := filepath.Join(dir, "docker")
	script := `#!/bin/sh
echo "$*" >> "` + logPath + `"
case "$1 $2" in
  "ps -aq") echo "ctr1" ;;
  "network ls") echo "net1" ;;
  "volume ls") echo "vol1" ;;
esac
exit 0
`
	if err := os.WriteFile(fakeDocker, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	CleanupRunResources(context.Background(), &ContainerEnv{Binary: fakeDocker}, "run42-abc", "")
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	log := string(raw)
	for _, want := range []string{
		"ps -aq --filter label=rtam-run-id=run42-abc",
		"rm -f ctr1",
		"network ls -q --filter label=rtam-run-id=run42-abc",
		"network rm net1",
		"volume ls -q --filter label=rtam-run-id=run42-abc",
		"volume rm -f vol1",
		"rmi -f rtam-dast-run42-abc",
	} {
		if !strings.Contains(log, want) {
			t.Fatalf("expected call %q in docker log:\n%s", want, log)
		}
	}
}
