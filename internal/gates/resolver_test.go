package gates

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestMissingToolFailClosedAndCIDigestEnforcement(t *testing.T) {
	ctx := context.Background()
	t.Setenv("RTAM_HOME", t.TempDir())
	t.Setenv("PATH", t.TempDir()) // Ensure neither binary nor podman/docker exist on PATH.
	t.Setenv("RTAM_CONTAINER_RUNTIME", "")

	validDigest := "ghcr.io/org/rtam-gates@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	_, err := ResolveTool(ctx, ToolSpec{Name: "definitely-missing-scanner"}, validDigest, true)
	var mErr *MissingToolError
	if !errors.As(err, &mErr) {
		t.Fatalf("expected MissingToolError, got %v", err)
	}

	// Unpinned mutable, malformed-digest, and whitespace tags in --ci mode must fail closed.
	for _, bad := range []string{
		"localhost/rtam-gates:dev",
		"ghcr.io/org/rtam-gates:latest",
		"ghcr.io/org/rtam-gates",
		"ghcr.io/org/rtam-gates:1-latest",
		"ghcr.io/org/rtam-gates:v0",
		"ghcr.io/org/rtam-gates:main-1",
		"ghcr.io/org/rtam-gates:dev-2026",
		"ghcr.io/org/rtam-gates@sha256:",
		"ghcr.io/org/rtam-gates@sha256:nothex",
		"ghcr.io/org/rtam-gates:1.8.1 bad",
	} {
		if IsPinnedGateImage(bad) {
			t.Fatalf("expected IsPinnedGateImage(%q) == false", bad)
		}
		_, err = ResolveTool(ctx, ToolSpec{Name: "gitleaks"}, bad, true)
		if !errors.As(err, &mErr) {
			t.Fatalf("expected MissingToolError for unpinned CI image %q, got %v", bad, err)
		}
	}
	// Exact versioned tags and strict 64-hex @sha256 digests are both accepted.
	for _, good := range []string{"ghcr.io/vrajeshshah/rtam-gates-core:1.8.1", "ghcr.io/org/rtam-gates:v2.16.0", "ghcr.io/org/rtam-gates:1.8.1-rc.1", validDigest} {
		if !IsPinnedGateImage(good) {
			t.Fatalf("expected IsPinnedGateImage(%q) == true", good)
		}
	}
}

func TestDetectContainerRuntimeForImagePrefersCachedRuntime(t *testing.T) {
	binDir := t.TempDir()
	// podman exists but does NOT have rtam-gates:ci; docker DOES.
	if err := os.WriteFile(filepath.Join(binDir, "podman"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "docker"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)
	t.Setenv("RTAM_CONTAINER_RUNTIME", "")

	rt, err := DetectContainerRuntimeForImage(context.Background(), "rtam-gates:ci")
	if err != nil || rt != "docker" {
		t.Fatalf("expected docker (image cached), got rt=%q err=%v", rt, err)
	}
}
