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

func TestV181SecurityHardening(t *testing.T) {
	// 1. Multi-level nonexistent bind mount through repo symlink must resolve outside repoRoot.
	repo := t.TempDir()
	outside := t.TempDir()
	link := filepath.Join(repo, "link")
	if err := os.Symlink(outside, link); err == nil {
		target := filepath.Join(link, "new_a", "new_b")
		if err := validateBindMountSource("app", target, repo); err == nil {
			t.Fatal("expected 2-level nonexistent symlink escape to be rejected")
		}
	}
	// 2. Host-escape Compose directives rejected.
	for _, svc := range []map[string]any{
		{"volumes_from": []any{"other"}},
		{"userns_mode": "host"},
		{"uts": "host"},
		{"cgroup": "host"},
		{"pid": "container:abc"},
		{"ipc": "container:abc"},
		{"device_cgroup_rules": []any{"a *:* rwm"}},
		{"cap_add": []any{"MKNOD"}},
		{"security_opt": []any{"systempaths=unconfined"}},
		{"security_opt": []any{"seccomp=/tmp/custom.json"}},
		{"build": map[string]any{"privileged": true}},
		{"build": map[string]any{"network": "host"}},
		{"build": map[string]any{"additional_contexts": map[string]any{"x": "/"}}},
	} {
		if err := checkComposeServiceHostSafety("app", svc); err == nil {
			t.Fatalf("expected COMPOSE_REJECTED for %+v", svc)
		}
	}
	// 3. DAST and UI fail closed on unpinned images in --ci mode.
	if _, err := RunTieredDAST(context.Background(), DASTContext{
		Tier: 2, CIMode: true,
		Config: &config.RepoConfig{
			Service:    config.ServiceConfig{Type: "http-api", ExposedSurfaces: []string{"http"}},
			GateImages: config.GateImagesConfig{DAST: "ghcr.io/vrajeshshah/rtam-gates-dast:latest"},
			DAST:       config.DASTConfig{Dockerfile: "Dockerfile.dast", HealthURL: "http://app:8080/health"},
		},
	}); err == nil || !strings.Contains(err.Error(), "must use a pinned version tag") {
		t.Fatalf("expected CI pin error from RunTieredDAST, got %v", err)
	}
	if _, err := RunUIRuntimeAudit(context.Background(), UIRuntimeReq{
		HasUI: true, HasUIInDiff: true, CIMode: true,
		Config: &config.RepoConfig{
			UI: config.UIConfig{RuntimeEnabled: true, RunnerImage: "ghcr.io/vrajeshshah/rtam-gates-ui:latest"},
		},
	}); err == nil || !strings.Contains(err.Error(), "must use a pinned version tag") {
		t.Fatalf("expected CI pin error from RunUIRuntimeAudit, got %v", err)
	}
}
