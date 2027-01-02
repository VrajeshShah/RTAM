package gates

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestParseInspectOutputAndDumpContainerDiagLog(t *testing.T) {
	if oom, code, errMsg := parseInspectOutput("true|137|cgroup killed"); !oom || code != 137 || errMsg != "cgroup killed" {
		t.Fatalf("unexpected pipe parse: %v %d %q", oom, code, errMsg)
	}
	if oom, code, errMsg := parseInspectOutput("true 137"); !oom || code != 137 || errMsg != "" {
		t.Fatalf("unexpected space parse: %v %d %q", oom, code, errMsg)
	}
	if oom, code, errMsg := parseInspectOutput(""); oom || code != 0 || errMsg != "" {
		t.Fatalf("unexpected empty parse: %v %d %q", oom, code, errMsg)
	}

	if runtime.GOOS == "windows" {
		return
	}
	bin := filepath.Join(t.TempDir(), "fake-docker")
	script := "#!/bin/sh\nprintf '%512s' '' | tr ' ' '\\0'\nprintf 'OutOfMemoryError: Java heap space\\n'\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	got := dumpContainerDiagLog(bin, []string{"FOO=1"}, "rtam-zap-abc", "/home/zap/.ZAP/zap.log")
	if !strings.Contains(got, "OutOfMemoryError: Java heap space") {
		t.Fatalf("expected diag log tail, got %q", got)
	}
	if empty := dumpContainerDiagLog(filepath.Join(t.TempDir(), "missing"), nil, "c", "/tmp/x"); empty != "" {
		t.Fatalf("expected empty diag log on failure, got %q", empty)
	}
	err := FormatContainerInfraError(ContainerExecSpec{Tool: "zap", Image: "img", Timeout: 10}, ContainerExecResult{
		ExitCode: 137, StateError: "oom", DiagLog: "heap full",
	}, "detail")
	if !strings.Contains(err.Error(), "state_error: oom") || !strings.Contains(err.Error(), "diag_log:\nheap full") {
		t.Fatalf("expected state_error and diag_log in formatted error: %v", err)
	}
	tb := &tailBuffer{max: 8}
	if _, err := tb.Write([]byte("0123456789")); err != nil || !tb.truncated || string(tb.buf) != "23456789" {
		t.Fatalf("expected full overwrite tailBuffer, got %q trunc=%v err=%v", tb.buf, tb.truncated, err)
	}
	if _, err := tb.Write([]byte("ab")); err != nil || string(tb.buf) != "456789ab" {
		t.Fatalf("expected rolling drop tailBuffer, got %q err=%v", tb.buf, err)
	}
}
