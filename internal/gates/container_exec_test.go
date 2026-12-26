package gates

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExecContainerUnifiedLifecycleAndOOM(t *testing.T) {
	binDir := t.TempDir()
	fakeRuntime := filepath.Join(binDir, "docker")
	logFile := filepath.Join(t.TempDir(), "calls.log")
	script := `#!/bin/sh
echo "$*" >> "` + logFile + `"
case "$1" in
  inspect) echo "true 137"; exit 0 ;;
  rm) exit 0 ;;
  run)
    if echo "$*" | grep -q "oom-case"; then
      echo "killed" >&2
      exit 137
    fi
    echo "ok-out"
    exit 0
    ;;
esac
exit 0
`
	if err := os.WriteFile(fakeRuntime, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	ensureTarget := filepath.Join(t.TempDir(), "auto-created-out")
	res, err := ExecContainer(context.Background(), ContainerExecSpec{
		Tool:    "jscpd",
		Runtime: fakeRuntime,
		Image:   "rtam-gates:test",
		Args:    []string{"echo", "ok"},
		Mounts:  []ContainerMount{{HostPath: ensureTarget, ContainerPath: "/reports", EnsureDir: true}},
		Memory:  "1g",
		Timeout: 10 * time.Second,
	})
	if err != nil || !strings.Contains(string(res.Stdout), "ok-out") {
		t.Fatalf("expected clean ExecContainer pass, got res=%+v err=%v", res, err)
	}
	if info, serr := os.Stat(ensureTarget); serr != nil || !info.IsDir() {
		t.Fatalf("expected EnsureDir to create %s, err=%v", ensureTarget, serr)
	}
	callsRaw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	calls := string(callsRaw)
	if !strings.Contains(calls, "--name rtam-jscpd-") || !strings.Contains(calls, "--memory 1g") || !strings.Contains(calls, "rm -f rtam-jscpd-") {
		t.Fatalf("expected unique name, memory flag, and guaranteed rm -f, got calls:\n%s", calls)
	}

	oomSpec := ContainerExecSpec{Tool: "schemathesis", Runtime: fakeRuntime, Image: "rtam-gates:test", Args: []string{"oom-case"}, Timeout: 10 * time.Second}
	oomRes, oomErr := ExecContainer(context.Background(), oomSpec)
	if oomErr == nil || !oomRes.OOMKilled || oomRes.ExitCode != 137 || !IsContainerInfraFailure(oomRes) {
		t.Fatalf("expected OOMKilled exit 137 infra classification, got res=%+v err=%v", oomRes, oomErr)
	}
	formatted := FormatContainerInfraError(oomSpec, oomRes, string(oomRes.Combined()))
	if !strings.Contains(formatted.Error(), "DAST_INFRA_ERROR (schemathesis)") || !strings.Contains(formatted.Error(), "oom_killed=true") {
		t.Fatalf("unexpected formatted infra error: %v", formatted)
	}
}
