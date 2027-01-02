package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

func TestPerformUpgradeLifecycleAndSkillSync(t *testing.T) {
	ctx := context.Background()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("RTAM_HOME", filepath.Join(home, ".rtam"))

	// Seed an installed user skill directory and an outdated .old exe file.
	skillDir := filepath.Join(home, ".claude", "skills", "rtam")
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatal(err)
	}
	exeDir := t.TempDir()
	exePath := filepath.Join(exeDir, "rtam")
	oldPath := exePath + ".old"
	if err := os.WriteFile(oldPath, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Fake new binary that outputs valid SKILLS_SYNCED JSON when called with `upgrade --sync-skills-only --json`.
	newScript := "#!/bin/sh\necho '{\"ok\":true,\"status\":\"SKILLS_SYNCED\",\"updated_skills\":[\"" + skillDir + "\"]}'\n"
	sum := sha256.Sum256([]byte(newScript))
	goodHex := hex.EncodeToString(sum[:])
	asset := releaseAssetName(runtime.GOOS, runtime.GOARCH)

	mux := http.NewServeMux()
	mux.HandleFunc("/latest", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/releases/tag/v1.0.1", http.StatusFound)
	})
	mux.HandleFunc("/download/v1.0.1/checksums.txt", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(goodHex + "  " + asset + "\n"))
	})
	mux.HandleFunc("/download/v1.0.1/"+asset, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(newScript))
	})
	mux.HandleFunc("/download/v1.0.2/checksums.txt", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("0", 64) + "  " + asset + "\n"))
	})
	mux.HandleFunc("/download/v1.0.2/"+asset, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("tampered"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// 1. Dry run resolves v1.0.1 without touching binary.
	dry, err := PerformUpgrade(ctx, UpgradeOptions{BaseURL: srv.URL, DryRun: true, ExePath: exePath, CurrentVersion: "1.0.0"})
	if err != nil || dry.Status != "DRY_RUN" || dry.TargetVersion != "1.0.1" {
		t.Fatalf("dry-run upgrade failed: %+v %v", dry, err)
	}

	// 2. Real upgrade swaps binary and triggers new binary skill sync.
	up, err := PerformUpgrade(ctx, UpgradeOptions{BaseURL: srv.URL, SkipImage: true, ExePath: exePath, CurrentVersion: "1.0.0"})
	if err != nil || up.Status != "UPGRADED" || len(up.UpdatedSkills) != 1 {
		t.Fatalf("upgrade failed: %+v %v", up, err)
	}
	gotBin, err := os.ReadFile(exePath)
	if err != nil || string(gotBin) != newScript {
		t.Fatalf("expected replaced binary content, err=%v", err)
	}

	// 3. Up-to-date refreshes skills cleanly via embedded SyncInstalledSkills.
	same, err := PerformUpgrade(ctx, UpgradeOptions{BaseURL: srv.URL, Version: "v1.0.1", SkipImage: true, ExePath: exePath, CurrentVersion: "1.0.1"})
	if err != nil || same.Status != "UP_TO_DATE" || len(same.UpdatedSkills) != 1 {
		t.Fatalf("up-to-date failed: %+v %v", same, err)
	}
	if _, err := os.Stat(oldPath); !os.IsNotExist(err) {
		t.Fatalf("expected .old binary cleaned up, got err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(skillDir, "SKILL.md")); err != nil {
		t.Fatalf("expected SKILL.md refreshed by SyncInstalledSkills: %v", err)
	}

	// 4. Direct --sync-skills-only mode.
	synced, err := PerformUpgrade(ctx, UpgradeOptions{SyncSkillsOnly: true, ExePath: exePath})
	if err != nil || synced.Status != "SKILLS_SYNCED" {
		t.Fatalf("sync-skills-only failed: %+v %v", synced, err)
	}

	// 5. SHA-256 mismatch fails closed before touching executable.
	if _, err := PerformUpgrade(ctx, UpgradeOptions{BaseURL: srv.URL, Version: "1.0.2", Force: true, SkipImage: true, ExePath: exePath, CurrentVersion: "1.0.1"}); err == nil || !strings.Contains(err.Error(), "UPGRADE_SHA256_MISMATCH") {
		t.Fatalf("expected UPGRADE_SHA256_MISMATCH, got %v", err)
	}
	if _, err := ParseChecksumForAsset("abc  foo\n", asset); err == nil {
		t.Fatal("expected UPGRADE_CHECKSUM_MISSING")
	}
	if _, err := ParseChecksumForAsset("short  "+asset+"\n", asset); err == nil {
		t.Fatal("expected UPGRADE_CHECKSUM_INVALID")
	}
	if got := selectRepoDigest("docker.io/other@sha256:1111\nghcr.io/vrajeshshah/rtam-gates-core@sha256:2222\n", "ghcr.io/vrajeshshah/rtam-gates-core"); got != "ghcr.io/vrajeshshah/rtam-gates-core@sha256:2222" {
		t.Fatalf("unexpected selectRepoDigest result: %q", got)
	}
	if got := selectRepoDigest("no-digest-here\n", "ghcr.io/vrajeshshah/rtam-gates-core"); got != "" {
		t.Fatalf("expected empty selectRepoDigest, got %q", got)
	}
}

func TestInstallStateSelfHealsMissingSkillsAndDoctorDetectsDrift(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("RTAM_HOME", filepath.Join(home, ".rtam"))

	// 1. No targets recorded or detected emits explicit warning note instead of silent success.
	updated, note, err := SyncInstalledSkills("")
	if err != nil || len(updated) != 0 || !strings.Contains(note, "rtam setup") {
		t.Fatalf("expected warning note when no skill targets exist, got updated=%v note=%q err=%v", updated, note, err)
	}

	// 2. Only existing harness directories on disk are synced (missing ~/.claude is NOT force-created).
	if err := os.MkdirAll(filepath.Join(home, ".gemini"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := SaveInstallState(&InstallState{
		RTAMVersion:  RTAMVersion,
		Stacks:       []string{"go"},
		ScannerMode:  "container",
		SkillTargets: []string{"claude", "antigravity"},
	}); err != nil {
		t.Fatal(err)
	}
	claudeDir := filepath.Join(home, ".claude", "skills", "rtam")
	_ = os.RemoveAll(claudeDir)
	checks := checkInstallStateAndSkills()
	if len(checks) != 2 || checks[1].Status != "WARN" || !strings.Contains(checks[1].Detail, "claude:missing") {
		t.Fatalf("expected doctor skills WARN for missing claude dir, got %+v", checks)
	}

	autoTargets, err := ResolveSkillTargets("auto")
	if err != nil || len(autoTargets) != 1 || autoTargets[0] != "antigravity" {
		t.Fatalf("expected ResolveSkillTargets(auto) to return only [antigravity], got %v err=%v", autoTargets, err)
	}
	updated, note, err = SyncInstalledSkills("")
	if err != nil || note != "" || len(updated) != 1 || !strings.Contains(updated[0], ".gemini") {
		t.Fatalf("expected only existing antigravity target synced, got updated=%v note=%q err=%v", updated, note, err)
	}
	if _, err := os.Stat(filepath.Join(home, ".claude")); !os.IsNotExist(err) {
		t.Fatalf("expected missing ~/.claude NOT force-created, stat err=%v", err)
	}
	checks = checkInstallStateAndSkills()
	if checks[0].Status != "OK" || checks[1].Status != "OK" {
		t.Fatalf("expected doctor install_state and skills OK after sync, got %+v", checks)
	}

	// 3. Stale SKILL.md is detected via content hash drift.
	agDir := filepath.Join(home, ".gemini", "config", "skills", "rtam")
	if err := os.WriteFile(filepath.Join(agDir, "SKILL.md"), []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	checks = checkInstallStateAndSkills()
	if checks[1].Status != "WARN" || !strings.Contains(checks[1].Detail, "antigravity:outdated") {
		t.Fatalf("expected doctor skills WARN for outdated SKILL.md, got %+v", checks)
	}
}

func TestEnsureNoActiveRunLocksProjectsLayout(t *testing.T) {
	home := t.TempDir()
	runDir := filepath.Join(home, "projects", "proj-abc", "runs", "run-1")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	store := &state.Store{RootDir: home, RepoID: "proj-abc", RunID: "run-1", RunDir: runDir}
	unlock, err := store.Lock(false)
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureNoActiveRunLocks(home); err == nil {
		unlock()
		t.Fatal("expected ensureNoActiveRunLocks to block active lock under projects/*/runs/")
	}
	unlock()
	if err := ensureNoActiveRunLocks(home); err != nil {
		t.Fatalf("expected unlocked run to pass, got %v", err)
	}
}

func TestEvidenceSchemaAcceptsExpandedScopeAndEscapesMarkdown(t *testing.T) {
	runDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(runDir, "spec-verdict.json"), []byte(`{"status":"PASS"}`), 0o600)
	st := &state.RunState{
		RunID: "run-ev-1", BaseSHA: "1111111", CommitSHA: "2222222", Tier: 2,
		Audit:         "GREEN",
		GateResults:   map[string]string{"unit": "PASS"},
		ExpandedScope: []state.ExpandedScopeEntry{{Files: []string{"pkg/a.go"}, Reason: "need | helper\nline2", AddedAt: "2026-12-29T00:00:00Z"}},
	}
	ev, err := BuildEvidence(EvidenceInput{
		State: st, Authority: "LOCAL_INFORMATIVE", CommitSHA: "2222222",
		RTAMVersion: "1.8.0", RunDir: runDir,
	})
	if err != nil {
		t.Fatalf("BuildEvidence with expanded_scope failed: %v", err)
	}
	if len(ev.AIAttestations) != 1 {
		t.Fatalf("expected 1 AI attestation, got %v", ev.AIAttestations)
	}
	if err := config.ValidateValue("evidence.schema.json", ev); err != nil {
		t.Fatalf("evidence with expanded_scope failed schema validation: %v", err)
	}
	md := RenderPREvidenceMarkdown(ev, nil)
	if !strings.Contains(md, "## Expanded Scope") || !strings.Contains(md, `need \| helper line2`) {
		t.Fatalf("expected escaped Expanded Scope table, got:\n%s", md)
	}
}
