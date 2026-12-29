package runtime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
)

func TestValidateBindMountRejectsSymlinkEscape(t *testing.T) {
	repo := t.TempDir()
	outside := t.TempDir()
	link := filepath.Join(repo, "escape")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if err := validateBindMountSource("app", link, repo); err == nil {
		t.Fatal("expected symlink escaping repo root to be rejected")
	}
}

func TestRunSmokeLoadSkipsUnreachableInternalAlias(t *testing.T) {
	res, err := RunSmokeLoadTest(context.Background(), LoadSmokeReq{
		NetName: "rtam-net-123",
		Config: &config.RepoConfig{
			Perf: config.PerfConfig{LoadEnabled: true},
			DAST: config.DASTConfig{HealthURL: "http://app:8080/health"},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Status != "SKIPPED" || !strings.Contains(res.Reason, "internal Docker alias") {
		t.Fatalf("expected SKIPPED with internal alias reason, got %+v", res)
	}
}

func TestRejectComposeVolumeDriverOptsHostEscape(t *testing.T) {
	doc := map[string]any{
		"volumes": map[string]any{
			"esc": map[string]any{
				"driver":      "local",
				"driver_opts": map[string]any{"type": "none", "o": "bind", "device": "/"},
			},
		},
	}
	if err := rejectExternalComposeResources(doc); err == nil || !strings.Contains(err.Error(), "driver_opts") {
		t.Fatalf("expected driver_opts host-escape rejection, got %v", err)
	}
}
