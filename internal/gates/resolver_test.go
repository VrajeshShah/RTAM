package gates

import (
	"context"
	"errors"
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
