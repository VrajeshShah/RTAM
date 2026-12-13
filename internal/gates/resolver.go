package gates

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/rtam-dev/rtam/internal/state"
)

// ToolResolutionMode describes how a required gate binary was resolved.
type ToolResolutionMode string

const (
	ModeHostCache ToolResolutionMode = "HOST_CACHE"
	ModeHostPATH  ToolResolutionMode = "HOST_PATH"
	ModeContainer ToolResolutionMode = "CONTAINER"
)

// ToolSpec identifies a language-agnostic scanner binary and version constraint.
type ToolSpec struct {
	Name            string
	VersionArgs     []string
	ExpectedVersion string
}

// ResolvedTool describes the resolved execution mode for a scanner.
type ResolvedTool struct {
	Name             string
	Mode             ToolResolutionMode
	BinaryPath       string
	ContainerRuntime string
	GateImage        string
	SELinuxSuffix    string
}

// MissingToolError represents Tier C fail-closed tool resolution failure.
type MissingToolError struct {
	Tool string
	Hint string
}

func (e *MissingToolError) Error() string {
	return fmt.Sprintf("MISSING_TOOL (%s): %s", e.Tool, e.Hint)
}

// ResolveTool applies the 3-tier fail-closed resolver:
// Tier A (~/.rtam/cache/tools/ -> PATH with version check) -> Tier B (pinned container) -> Tier C (fail closed).
func ResolveTool(ctx context.Context, spec ToolSpec, gateImage string, ciMode bool) (*ResolvedTool, error) {
	if rtamHome, herr := state.RTAMHome(); herr == nil && rtamHome != "" {
		cached := filepath.Join(rtamHome, "cache", "tools", spec.Name)
		if info, err := os.Stat(cached); err == nil && !info.IsDir() {
			if verifyToolVersion(ctx, cached, spec.VersionArgs, spec.ExpectedVersion) {
				return &ResolvedTool{
					Name:       spec.Name,
					Mode:       ModeHostCache,
					BinaryPath: cached,
				}, nil
			}
		}
	}

	if pathBin, err := exec.LookPath(spec.Name); err == nil {
		if verifyToolVersion(ctx, pathBin, spec.VersionArgs, spec.ExpectedVersion) {
			return &ResolvedTool{
				Name:       spec.Name,
				Mode:       ModeHostPATH,
				BinaryPath: pathBin,
			}, nil
		}
	}

	// Tier B: Container fallback (`podman` preferred, `docker` automatic fallback).
	if gateImage != "" {
		if ciMode && !strings.Contains(gateImage, "@sha256:") {
			return nil, &MissingToolError{
				Tool: spec.Name,
				Hint: fmt.Sprintf("gate_image %q must be pinned with @sha256: digest in --ci mode", gateImage),
			}
		}
		if rt, err := DetectContainerRuntime(); err == nil {
			return &ResolvedTool{
				Name:             spec.Name,
				Mode:             ModeContainer,
				ContainerRuntime: rt,
				GateImage:        gateImage,
				SELinuxSuffix:    detectSELinuxMountSuffix(),
			}, nil
		}
	}

	return nil, &MissingToolError{
		Tool: spec.Name,
		Hint: fmt.Sprintf("install %s via `rtam bootstrap`, add pinned %s to PATH, or configure podman/docker with gate_image", spec.Name, spec.Name),
	}
}

// DetectContainerRuntime returns "podman" (preferred), "docker" fallback, or RTAM_CONTAINER_RUNTIME override.
func DetectContainerRuntime() (string, error) {
	if override := strings.TrimSpace(os.Getenv("RTAM_CONTAINER_RUNTIME")); override != "" {
		if _, err := exec.LookPath(override); err != nil {
			return "", fmt.Errorf("RTAM_CONTAINER_RUNTIME=%q not found: %w", override, err)
		}
		return override, nil
	}
	if _, err := exec.LookPath("podman"); err == nil {
		return "podman", nil
	}
	if _, err := exec.LookPath("docker"); err == nil {
		return "docker", nil
	}
	return "", errors.New("neither podman nor docker found in PATH")
}

func verifyToolVersion(ctx context.Context, binPath string, versionArgs []string, expected string) bool {
	if expected == "" {
		return true
	}
	args := versionArgs
	if len(args) == 0 {
		args = []string{"--version"}
	}
	cmd := exec.CommandContext(ctx, binPath, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return false
	}
	return strings.Contains(out.String(), expected)
}

func detectSELinuxMountSuffix() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	if data, err := os.ReadFile("/sys/fs/selinux/enforce"); err == nil && strings.TrimSpace(string(data)) == "1" {
		return ",z"
	}
	return ""
}
