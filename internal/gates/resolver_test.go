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

	_, err := ResolveTool(ctx, ToolSpec{Name: "definitely-missing-scanner"}, "ghcr.io/org/rtam-gates@sha256:abc123", true)
	var mErr *MissingToolError
	if !errors.As(err, &mErr) {
		t.Fatalf("expected MissingToolError, got %v", err)
	}

	// Unpinned mutable tags in --ci mode must fail closed even before runtime check.
	for _, bad := range []string{"localhost/rtam-gates:dev", "ghcr.io/org/rtam-gates:latest", "ghcr.io/org/rtam-gates"} {
		_, err = ResolveTool(ctx, ToolSpec{Name: "gitleaks"}, bad, true)
		if !errors.As(err, &mErr) {
			t.Fatalf("expected MissingToolError for unpinned CI image %q, got %v", bad, err)
		}
	}
	// Exact versioned tags and @sha256 digests are both accepted.
	for _, good := range []string{"ghcr.io/vrajeshshah/rtam-gates-core:1.8.1", "ghcr.io/org/rtam-gates:v2.16.0", "ghcr.io/org/rtam-gates@sha256:abc123"} {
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
