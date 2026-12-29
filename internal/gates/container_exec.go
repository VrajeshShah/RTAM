package gates

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/rtam-dev/rtam/internal/state"
)

// DefaultContainerTimeout caps individual scanner containers when no explicit timeout is configured.
const DefaultContainerTimeout = 300 * time.Second

// ContainerMount describes one host-to-container bind mount.
type ContainerMount struct {
	HostPath      string
	ContainerPath string
	ReadOnly      bool
	EnsureDir     bool
}

// ContainerExecSpec defines a single unified container invocation across all RTAM tools.
type ContainerExecSpec struct {
	Tool          string
	Runtime       string
	Env           []string
	Image         string
	Args          []string
	Network       string
	Labels        []string
	EnvVars       []string
	WorkDir       string
	Mounts        []ContainerMount
	SELinuxSuffix string
	Stdin         []byte
	Timeout       time.Duration
	Memory        string
}

// ContainerExecResult captures normalized execution output and container termination metadata.
type ContainerExecResult struct {
	ContainerName string
	Stdout        []byte
	Stderr        []byte
	ExitCode      int
	OOMKilled     bool
	TimedOut      bool
	Elapsed       time.Duration
}

// Combined returns stdout and stderr concatenated for tools/loggers that expect combined output.
func (r ContainerExecResult) Combined() []byte {
	if len(r.Stderr) == 0 {
		return r.Stdout
	}
	out := make([]byte, 0, len(r.Stdout)+len(r.Stderr))
	out = append(out, r.Stdout...)
	out = append(out, r.Stderr...)
	return out
}

// ExecContainer executes one containerized tool with a unique name, ensured mount directories,
// bounded timeout, optional memory limit, OOM/exit-code inspection before cleanup, and guaranteed removal.
func ExecContainer(ctx context.Context, spec ContainerExecSpec) (ContainerExecResult, error) {
	if err := ensureMountDirs(spec.Mounts); err != nil {
		return ContainerExecResult{}, err
	}
	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = DefaultContainerTimeout
	}
	cname := uniqueContainerName(spec.Tool)
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	args := assembleContainerArgs(spec, cname)
	cmd := exec.CommandContext(runCtx, spec.Runtime, args...)
	if len(spec.Env) > 0 {
		cmd.Env = spec.Env
	}
	if spec.Stdin != nil {
		cmd.Stdin = bytes.NewReader(spec.Stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	start := time.Now()
	err := cmd.Run()
	elapsed := time.Since(start)
	res := ContainerExecResult{
		ContainerName: cname,
		Stdout:        stdout.Bytes(),
		Stderr:        stderr.Bytes(),
		Elapsed:       elapsed,
		ExitCode:      containerExitCode(err),
		TimedOut:      errors.Is(runCtx.Err(), context.DeadlineExceeded),
	}
	defer removeContainer(spec.Runtime, spec.Env, cname)
	if err != nil {
		oom, stateExit := inspectContainerExit(spec.Runtime, spec.Env, cname)
		res.OOMKilled = oom
		if stateExit != 0 {
			res.ExitCode = stateExit
		}
		return res, err
	}
	return res, nil
}

// IsContainerInfraFailure reports whether a container failure reflects infrastructure/resource limits
// (exit 125, exit 137, OOMKilled, timeout, daemon unavailable, or Docker network errors).
func IsContainerInfraFailure(res ContainerExecResult) bool {
	if res.OOMKilled || res.TimedOut || res.ExitCode == 125 || res.ExitCode == 137 {
		return true
	}
	low := strings.ToLower(string(res.Combined()))
	for _, tok := range []string{
		"failed to connect to the docker api",
		"cannot connect to the docker daemon",
		"cannot connect to podman",
		"permission denied while trying to connect to the docker",
	} {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return strings.Contains(low, "network ") && (strings.Contains(low, "not found") || strings.Contains(low, "already exists"))
}

// InfraError marks a container/network/runtime failure deterministically (instead of substring matching).
type InfraError struct {
	Err error
}

func (e *InfraError) Error() string { return e.Err.Error() }
func (e *InfraError) Unwrap() error { return e.Err }

// WrapInfraError wraps err in a typed InfraError sentinel.
func WrapInfraError(err error) error {
	if err == nil {
		return nil
	}
	return &InfraError{Err: err}
}

// FormatContainerInfraError produces a uniform actionable DAST_INFRA_ERROR diagnostic.
func FormatContainerInfraError(spec ContainerExecSpec, res ContainerExecResult, detail string) error {
	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = DefaultContainerTimeout
	}
	memLabel := strings.TrimSpace(spec.Memory)
	if memLabel == "" {
		memLabel = "default"
	}
	tool := sanitizeContainerLabel(spec.Tool)
	cmdLine := formatRedactedContainerCmd(spec)
	base := fmt.Errorf("DAST_INFRA_ERROR (%s): exit=%d oom_killed=%t timed_out=%t elapsed=%s timeout=%s memory=%s — increase Docker/Colima RAM or configure dast.scanner_memory / dast.scanner_timeout_seconds in rtam.yaml",
		tool, res.ExitCode, res.OOMKilled, res.TimedOut, res.Elapsed.Round(time.Millisecond), timeout, memLabel)
	if cmdLine != "" {
		base = fmt.Errorf("%w\ncmd: %s", base, cmdLine)
	}
	if strings.TrimSpace(detail) != "" {
		return &InfraError{Err: fmt.Errorf("%w\n%s", base, strings.TrimSpace(detail))}
	}
	return &InfraError{Err: base}
}

func formatRedactedContainerCmd(spec ContainerExecSpec) string {
	if spec.Runtime == "" && spec.Image == "" {
		return ""
	}
	parts := []string{spec.Runtime, "run"}
	if spec.Network != "" {
		parts = append(parts, "--network", spec.Network)
	}
	if mem := strings.TrimSpace(spec.Memory); mem != "" {
		parts = append(parts, "--memory", mem)
	}
	if spec.Image != "" {
		parts = append(parts, spec.Image)
	}
	if len(spec.Args) > 0 {
		parts = append(parts, spec.Args[0])
	}
	return strings.Join(parts, " ")
}

func ensureMountDirs(mounts []ContainerMount) error {
	for _, m := range mounts {
		if !m.EnsureDir || m.HostPath == "" {
			continue
		}
		if err := os.MkdirAll(m.HostPath, state.DirPerm); err != nil {
			return fmt.Errorf("DAST_INFRA_ERROR: prepare mount directory %s: %w", m.HostPath, err)
		}
	}
	return nil
}

func assembleContainerArgs(spec ContainerExecSpec, cname string) []string {
	args := []string{"run", "--name", cname}
	if spec.Stdin != nil {
		args = append(args, "-i")
	}
	if spec.Network != "" {
		args = append(args, "--network", spec.Network)
	}
	if mem := strings.TrimSpace(spec.Memory); mem != "" {
		args = append(args, "--memory", mem)
	}
	for _, l := range spec.Labels {
		args = append(args, "--label", l)
	}
	for _, e := range spec.EnvVars {
		args = append(args, "-e", e)
	}
	if spec.WorkDir != "" {
		args = append(args, "-w", spec.WorkDir)
	}
	for _, m := range spec.Mounts {
		hostPath := m.HostPath
		if resolved, rerr := filepath.EvalSymlinks(hostPath); rerr == nil {
			hostPath = resolved
		}
		mode := ":rw"
		if m.ReadOnly {
			mode = ":ro"
		}
		args = append(args, "-v", fmt.Sprintf("%s:%s%s%s", hostPath, m.ContainerPath, mode, spec.SELinuxSuffix))
	}
	args = append(args, spec.Image)
	return append(args, spec.Args...)
}

func uniqueContainerName(tool string) string {
	var b [3]byte
	_, _ = rand.Read(b[:])
	return "rtam-" + sanitizeContainerLabel(tool) + "-" + hex.EncodeToString(b[:])
}

func sanitizeContainerLabel(tool string) string {
	t := strings.ToLower(strings.TrimSpace(tool))
	if t == "" {
		return "tool"
	}
	var b strings.Builder
	for _, r := range t {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return b.String()
}

func containerExitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return 1
}

func inspectContainerExit(runtime string, env []string, cname string) (bool, int) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, runtime, "inspect", "--format", "{{.State.OOMKilled}} {{.State.ExitCode}}", cname)
	if len(env) > 0 {
		cmd.Env = env
	}
	raw, err := cmd.Output()
	if err != nil {
		return false, 0
	}
	fields := strings.Fields(strings.TrimSpace(string(raw)))
	oom := len(fields) >= 1 && fields[0] == "true"
	exitCode := 0
	if len(fields) >= 2 {
		_, _ = fmt.Sscanf(fields[1], "%d", &exitCode)
	}
	return oom, exitCode
}

func removeContainer(runtime string, env []string, cname string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, runtime, "rm", "-f", cname)
	if len(env) > 0 {
		cmd.Env = env
	}
	_ = cmd.Run()
}
