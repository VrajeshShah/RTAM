package runtime

import (
	"strings"
	"testing"
	"time"

	"github.com/rtam-dev/rtam/internal/gates"
)

func TestApplyZAPDefaultsAndInfraErrorFormatting(t *testing.T) {
	spec := gates.ContainerExecSpec{Tool: "zap", Image: "ghcr.io/vrajeshshah/rtam-gates-dast:1.9.0", Timeout: 600 * time.Second}
	applyZAPDefaults(&spec)
	if spec.Memory != "2g" || spec.DiagLogPath != "/home/zap/.ZAP/zap.log" {
		t.Fatalf("expected default 2g memory and zap.log diag path, got %+v", spec)
	}
	foundJava := false
	for _, kv := range spec.EnvVars {
		if kv == "JAVA_TOOL_OPTIONS=-Xmx1024m" {
			foundJava = true
		}
	}
	if !foundJava {
		t.Fatalf("expected JAVA_TOOL_OPTIONS=-Xmx1024m, got %v", spec.EnvVars)
	}

	// Explicit memory and JAVA_TOOL_OPTIONS are preserved.
	custom := gates.ContainerExecSpec{Tool: "zap", Memory: "4g", EnvVars: []string{"JAVA_TOOL_OPTIONS=-Xmx2048m"}}
	applyZAPDefaults(&custom)
	if custom.Memory != "4g" || len(custom.EnvVars) != 1 {
		t.Fatalf("expected explicit settings preserved, got %+v", custom)
	}

	err := gates.FormatContainerInfraError(spec, gates.ContainerExecResult{
		ExitCode: 137, StateError: "cgroup killed", DiagLog: "OutOfMemoryError: Java heap space", Elapsed: 42 * time.Second,
	}, "tail output")
	msg := err.Error()
	for _, want := range []string{"exit=137", "state_error: cgroup killed", "diag_log:", "Java heap space", "rtam run tune"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("expected %q in formatted infra error: %s", want, msg)
		}
	}

	// Custom authSeed tokens in DiagLog and StateError must be scrubbed before formatting.
	seed := &AuthSeedPayload{Headers: map[string]string{"X-Custom-Auth": "super-secret-value-999"}}
	scrubRes := gates.ContainerExecResult{
		ExitCode: 137, StateError: "bad super-secret-value-999", DiagLog: "replacer=super-secret-value-999",
	}
	scrubRes.DiagLog = scrubSecrets(scrubRes.DiagLog, seed)
	scrubRes.StateError = scrubSecrets(scrubRes.StateError, seed)
	scrubMsg := gates.FormatContainerInfraError(spec, scrubRes, "").Error()
	if strings.Contains(scrubMsg, "super-secret-value-999") {
		t.Fatalf("expected custom authSeed secret scrubbed from infra error: %s", scrubMsg)
	}
}
