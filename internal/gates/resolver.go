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
	"time"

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
		if ciMode && !IsPinnedGateImage(gateImage) {
			return nil, &MissingToolError{
				Tool: spec.Name,
				Hint: fmt.Sprintf("gate_images.%s %q must use a pinned version tag (e.g. :1.8.1) or @sha256: digest in --ci mode (never :latest or untagged)", RoleForTool(spec.Name), gateImage),
			}
		}
		if rt, err := DetectContainerRuntimeForImage(ctx, gateImage); err == nil {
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
		Hint: fmt.Sprintf("install %s via `rtam run bootstrap`, add pinned %s to PATH, or configure podman/docker with gate_images.%s", spec.Name, spec.Name, RoleForTool(spec.Name)),
	}
}

// IsPinnedGateImage reports whether ref is pinned via an immutable @sha256: digest
// or an explicit versioned tag (rejecting empty, untagged, placeholder, and mutable tags).
func IsPinnedGateImage(ref string) bool {
	s := strings.TrimSpace(ref)
	if s == "" || strings.Contains(s, "REPLACE_WITH_PINNED_DIGEST") {
		return false
	}
	if strings.Contains(s, "@sha256:") {
		return true
	}
	lastSlash := strings.LastIndex(s, "/")
	colon := strings.LastIndex(s, ":")
	if colon <= lastSlash || colon == len(s)-1 {
		return false
	}
	tag := strings.ToLower(s[colon+1:])
	switch tag {
	case "latest", "main", "master", "dev", "edge", "nightly", "canary", "snapshot", "ci", "local":
		return false
	}
	// Require at least one digit so tags like ":stable" or ":prod" aren't treated as version pins.
	for _, r := range tag {
		if r >= '0' && r <= '9' {
			return true
		}
	}
	return false
}

// DetectContainerRuntimeForImage prefers the runtime (podman or docker) that already has gateImage cached locally.
func DetectContainerRuntimeForImage(ctx context.Context, gateImage string) (string, error) {
	if override := strings.TrimSpace(os.Getenv("RTAM_CONTAINER_RUNTIME")); override != "" {
		if _, err := exec.LookPath(override); err != nil {
			return "", fmt.Errorf("RTAM_CONTAINER_RUNTIME=%q not found: %w", override, err)
		}
		return override, nil
	}
	var available []string
	for _, rt := range []string{"podman", "docker"} {
		if _, err := exec.LookPath(rt); err == nil {
			available = append(available, rt)
		}
	}
	if len(available) == 0 {
		return "", errors.New("neither podman nor docker found in PATH")
	}
	if len(available) == 1 || strings.TrimSpace(gateImage) == "" {
		return available[0], nil
	}
	for _, rt := range available {
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := exec.CommandContext(probeCtx, rt, "image", "inspect", gateImage).Run()
		cancel()
		if err == nil {
			return rt, nil
		}
	}
	return available[0], nil
}

// DetectContainerRuntime returns "podman" (preferred), "docker" fallback, or RTAM_CONTAINER_RUNTIME override.
func DetectContainerRuntime() (string, error) {
	return DetectContainerRuntimeForImage(context.Background(), "")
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
