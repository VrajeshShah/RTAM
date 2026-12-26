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

	// Unpinned tag in --ci mode must fail closed even before runtime check.
	_, err = ResolveTool(ctx, ToolSpec{Name: "gitleaks"}, "localhost/rtam-gates:dev", true)
	if !errors.As(err, &mErr) {
		t.Fatalf("expected MissingToolError for unpinned CI image, got %v", err)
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
