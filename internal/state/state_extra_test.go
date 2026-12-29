package state

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStoreHelpersSnapshotAndTelemetry(t *testing.T) {
	home := t.TempDir()
	t.Setenv("RTAM_HOME", home)
	repoRoot := t.TempDir()

	if _, err := OpenExistingRunStore(repoRoot, "missing-run"); err == nil {
		t.Fatal("expected OpenExistingRunStore error for absent run")
	}

	store, err := OpenRunStore(repoRoot, "20261213-tele")
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenExistingRunStore(repoRoot, "20261213-tele")
	if err != nil || !strings.HasSuffix(reopened.ReportsDir(), "reports") || !strings.HasSuffix(reopened.TempGitleaksDir(), "tmp-gitleaks") {
		t.Fatalf("unexpected reopened store: %+v %v", reopened, err)
	}

	tmpDir, err := MkdirTemp("rtam-dir-*")
	if err != nil || !strings.HasPrefix(tmpDir, filepath.Join(home, "tmp")) {
		t.Fatalf("expected tmpDir under RTAM_HOME/tmp, got %q %v", tmpDir, err)
	}
	_ = os.RemoveAll(tmpDir)
	tmpFile, err := CreateTemp("rtam-file-*.txt")
	if err != nil {
		t.Fatal(err)
	}
	tmpPath := tmpFile.Name()
	_ = tmpFile.Close()
	_ = os.Remove(tmpPath)

	if err := store.AppendLedger("## Round 1\n- fixed"); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteRunFile("artifact.json", []byte(`{"ok":true}`)); err != nil {
		t.Fatal(err)
	}
	if raw, err := store.ReadRunFile("artifact.json"); err != nil || string(raw) != `{"ok":true}` {
		t.Fatalf("ReadRunFile mismatch: %q %v", string(raw), err)
	}

	writeFile(t, filepath.Join(repoRoot, "src", "a.go"), "package a\n")
	writeFile(t, filepath.Join(repoRoot, ".env.test"), "SECRET=1\n")
	snapDir, err := store.SaveSnapshot(1, repoRoot, ".", []ChangedEntry{
		{Path: "src/a.go", Status: "R", OldPath: "src/old_a.go"},
		{Path: "src/gone.go", Status: "D"},
		{Path: ".env.test", Status: "M"},
	}, []string{".env.test"})
	if err != nil {
		t.Fatalf("SaveSnapshot failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(snapDir, "files", "src", "a.go")); err != nil {
		t.Fatalf("expected snapshot copy of src/a.go: %v", err)
	}
	if _, err := os.Stat(filepath.Join(snapDir, "files", ".env.test")); !os.IsNotExist(err) {
		t.Fatalf("expected protected .env.test excluded from snapshot, err=%v", err)
	}

	rec := TelemetryRecord{RunID: "run-1", RepoID: store.RepoID, CommitSHA: "deadbeef", Tier: 1, Outcome: "COMPLETED"}
	if err := EmitTelemetry(home, rec); err != nil {
		t.Fatalf("EmitTelemetry 1 failed: %v", err)
	}
	if err := EmitTelemetry(home, rec); err != nil {
		t.Fatalf("EmitTelemetry dedupe failed: %v", err)
	}
	rawTel, err := os.ReadFile(filepath.Join(home, "telemetry.jsonl"))
	if err != nil || strings.Count(strings.TrimSpace(string(rawTel)), "\n") != 0 {
		t.Fatalf("expected single deduped telemetry line, got %q %v", string(rawTel), err)
	}
}

func TestGitHelpersAndCommittedNetManifest(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	execCmd(t, dir, "git", "init")
	execCmd(t, dir, "git", "config", "user.email", "test@rtam.dev")
	execCmd(t, dir, "git", "config", "user.name", "RTAM Test")

	writeFile(t, filepath.Join(dir, "app.go"), "package main\nfunc A() {}\n")
	writeFile(t, filepath.Join(dir, "old.go"), "package main\nfunc Old() {}\n")
	writeFile(t, filepath.Join(dir, "del.go"), "package main\nfunc Del() {}\n")
	writeFile(t, filepath.Join(dir, ".env.test"), "SECRET=base\n")
	execCmd(t, dir, "git", "add", "-A")
	execCmd(t, dir, "git", "commit", "-m", "base")

	gc, err := NewGitClient(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	baseSHA, err := gc.RevParse(ctx, "HEAD")
	if err != nil {
		t.Fatal(err)
	}

	writeFile(t, filepath.Join(dir, "app.go"), "package main\nfunc A() { _ = 1 }\n")
	execCmd(t, dir, "git", "mv", "old.go", "new.go")
	execCmd(t, dir, "git", "rm", "del.go")
	execCmd(t, dir, "git", "add", "app.go")
	execCmd(t, dir, "git", "commit", "-m", "feat: update app")
	headSHA, err := gc.RevParse(ctx, "HEAD")
	if err != nil {
		t.Fatal(err)
	}

	if anc, err := gc.IsAncestor(ctx, baseSHA, headSHA); err != nil || !anc {
		t.Fatalf("expected baseSHA ancestor of headSHA, got %v %v", anc, err)
	}
	if anc, err := gc.IsAncestor(ctx, headSHA, baseSHA); err != nil || anc {
		t.Fatalf("expected headSHA not ancestor of baseSHA, got %v %v", anc, err)
	}
	if mb, err := gc.MergeBase(ctx, baseSHA, headSHA); err != nil || mb != baseSHA {
		t.Fatalf("unexpected merge-base: %s %v", mb, err)
	}
	if msg, err := gc.LogMessages(ctx, baseSHA+".."+headSHA); err != nil || !strings.Contains(msg, "feat: update app") {
		t.Fatalf("unexpected LogMessages: %q %v", msg, err)
	}
	if diffTxt, err := gc.DiffUnifiedZero(ctx, baseSHA, "app.go"); err != nil || !strings.Contains(diffTxt, "+func A()") {
		t.Fatalf("unexpected DiffUnifiedZero: %q %v", diffTxt, err)
	}
	if ls, err := gc.LsFiles(ctx); err != nil || len(ls) < 2 {
		t.Fatalf("unexpected LsFiles: %v %v", ls, err)
	}

	res, err := BuildCommittedNetManifest(ctx, ManifestReq{
		Git: gc, BaseSHA: baseSHA, CommitSHA: headSHA, ServiceRelDir: ".",
		AllowedRepoGlobs: []string{"*.go"}, ProtectedPaths: []string{".env.test"},
	})
	if err != nil || res.CanonicalHash == "" || len(res.Entries) != 3 {
		t.Fatalf("BuildCommittedNetManifest failed: %+v %v", res, err)
	}
	if _, err := BuildCommittedNetManifest(ctx, ManifestReq{
		Git: gc, BaseSHA: baseSHA, CommitSHA: headSHA, ServiceRelDir: ".",
		AllowedRepoGlobs: []string{"app.go"}, ProtectedPaths: []string{".env.test"},
	}); err == nil {
		t.Fatal("expected OUT_OF_SCOPE_EDIT on committed manifest")
	}

	protHash, err := BuildProtectedInputsManifest(dir, ".", []string{".env.test", "missing.env"})
	if err != nil || protHash == "" {
		t.Fatalf("BuildProtectedInputsManifest failed: %q %v", protHash, err)
	}
	if EmptyManifestHash() == "" {
		t.Fatal("expected non-empty EmptyManifestHash")
	}
	if (&ManifestError{Code: "C", Details: []string{"d"}}).Error() != "C: d" {
		t.Fatal("ManifestError.Error mismatch")
	}

	// Committed symlink inside repo resolves target content digest.
	if err := os.Symlink("app.go", filepath.Join(dir, "app_link.go")); err != nil {
		t.Fatal(err)
	}
	execCmd(t, dir, "git", "add", "app_link.go")
	execCmd(t, dir, "git", "commit", "-m", "feat: symlink")
	headLink, err := gc.RevParse(ctx, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if resLink, err := BuildCommittedNetManifest(ctx, ManifestReq{
		Git: gc, BaseSHA: baseSHA, CommitSHA: headLink, ServiceRelDir: ".",
		AllowedRepoGlobs: []string{"*.go"},
	}); err != nil || len(resLink.Records) == 0 {
		t.Fatalf("committed symlink manifest failed: %+v %v", resLink, err)
	}
	if pd, err := ComputePolicyManifestDigest(ctx, gc, "."); err != nil || pd == "" {
		t.Fatalf("ComputePolicyManifestDigest failed: %q %v", pd, err)
	}

	// Working-tree symlink, dangling symlink, mode normalization, and porcelain parsing.
	if err := os.Symlink("app.go", filepath.Join(dir, "wt_link.go")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("nonexistent.go", filepath.Join(dir, "dangling.go")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "run.sh"), "#!/bin/sh\necho hi\n")
	if err := os.Chmod(filepath.Join(dir, "run.sh"), 0o755); err != nil {
		t.Fatal(err)
	}
	if wm, err := BuildSourceManifest(ctx, ManifestReq{
		Git: gc, BaseSHA: baseSHA, ServiceRelDir: ".", AllowedRepoGlobs: []string{"*.go", "*.sh"},
	}); err != nil || len(wm.Records) == 0 {
		t.Fatalf("working-tree symlink/exec manifest failed: %+v %v", wm, err)
	}
	if normalizeMode("100755") != "100755" || normalizeMode("120000") != "120000" || normalizeMode("100644") != "100644" {
		t.Fatal("normalizeMode mismatch")
	}
	if err := os.Symlink("/etc/hosts", filepath.Join(dir, "escape.go")); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildSourceManifest(ctx, ManifestReq{
		Git: gc, BaseSHA: baseSHA, ServiceRelDir: ".", AllowedRepoGlobs: []string{"*.go", "*.sh"},
	}); err == nil {
		t.Fatal("expected symlink escape rejection")
	}

	// Exercise expandProtectedGlobMatches wildcard walk + store missing-state.json recovery.
	writeFile(t, filepath.Join(dir, "secrets", "app.env"), "K=V\n")
	if _, err := expandProtectedGlobMatches(dir, ".", []string{"secrets/*.env", "missing.env"}); err != nil {
		t.Fatalf("expandProtectedGlobMatches failed: %v", err)
	}
	home2 := t.TempDir()
	t.Setenv("RTAM_HOME", home2)
	st2, err := OpenRunStore(dir, "rebuild-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st2.AppendEvent("RUN_STARTED", map[string]any{"schema_version": 1, "run_id": "rebuild-1", "base_sha": "abcdef123456", "slug": "rebuild-1", "tier": 1, "status": "RUNNING"}); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(st2.RunDir, "state.json"))
	if rebuilt, _, err := st2.LoadOrRecover(); err != nil || rebuilt.RunID != "rebuild-1" {
		t.Fatalf("expected state.json rebuild from events.jsonl, got %+v %v", rebuilt, err)
	}
	if _, err := st2.AppendEvent("STATE_PATCH", map[string]any{
		"verified_files":    []string{"app.go"},
		"quality_metrics":   map[string]any{"diff_cov": 85.0},
		"mutation_result":   map[string]any{"killed": 9, "lived": 1},
		"logged_nits":       []FingerprintedFinding{{File: "app.go", Line: 1, Severity: "NIT"}},
		"accepted_findings": []FingerprintedFinding{},
		"gate_results":      map[string]string{"verify_fast": "PASS"},
		"needs_qa_rerun":    true,
		"qa_edits_allowed":  false,
	}); err != nil {
		t.Fatalf("STATE_PATCH full fields failed: %v", err)
	}
	if _, err := BuildSourceManifest(ctx, ManifestReq{
		Git: gc, BaseSHA: baseSHA, ServiceRelDir: ".", AllowedRepoGlobs: []string{"app.go"}, ProtectedPaths: []string{".env.test"},
	}); err == nil {
		t.Fatal("expected OUT_OF_SCOPE_EDIT on working-tree manifest")
	}
	if _, err := BuildCommittedNetManifest(ctx, ManifestReq{
		Git: gc, BaseSHA: baseSHA, CommitSHA: headLink, ServiceRelDir: ".", AllowedRepoGlobs: []string{"**"}, ProtectedPaths: []string{"app.go"},
	}); err == nil {
		t.Fatal("expected PROTECTED_FILE_EXPOSED on committed manifest")
	}

	// Ledger corruption checks: empty middle line, broken hash chain, missing file state.
	evPath := filepath.Join(st2.RunDir, "events.jsonl")
	rawEv, err := os.ReadFile(evPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(evPath, append([]byte("\n"), rawEv...), FilePerm); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st2.LoadOrRecover(); err == nil {
		t.Fatal("expected ErrStateLedgerCorrupted on empty middle line")
	}
	if err := os.WriteFile(evPath, []byte(`{"seq":1,"type":"RUN_STARTED","prev_hash":"bad","event_hash":"bad","payload":{}}`+"\n"), FilePerm); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st2.LoadOrRecover(); err == nil {
		t.Fatal("expected ErrStateLedgerCorrupted on bad hash")
	}
	if _, err := BuildSourceManifest(ctx, ManifestReq{
		Git: gc, BaseSHA: baseSHA, ServiceRelDir: ".", AllowedRepoGlobs: []string{"**"}, ProtectedPaths: []string{"app.go"},
	}); err == nil {
		t.Fatal("expected PROTECTED_FILE_EXPOSED on working-tree manifest")
	}
	// Working-tree modified file that was deleted right before hashing.
	if _, _, err := hashWorkingEntries(dir, []ChangedEntry{{Path: "ghost.go", Status: "M"}}); err != nil {
		t.Fatalf("expected missing working file tolerated as absent, got %v", err)
	}

	// Verify truncated JSON tail without trailing newline is safely rolled back by LoadOrRecover.
	st3, err := OpenRunStore(dir, "tail-trunc")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st3.AppendEvent("RUN_STARTED", map[string]any{"schema_version": 1, "run_id": "tail-trunc", "base_sha": "abcdef123456", "slug": "tail-trunc", "tier": 1, "status": "RUNNING"}); err != nil {
		t.Fatal(err)
	}
	evP3 := filepath.Join(st3.RunDir, "events.jsonl")
	raw3, err := os.ReadFile(evP3)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(evP3, append(raw3, []byte(`{"seq":2,"trunc`)...), FilePerm); err != nil {
		t.Fatal(err)
	}
	if rec, evs, err := st3.LoadOrRecover(); err != nil || rec.RunID != "tail-trunc" || len(evs) != 1 {
		t.Fatalf("expected truncated tail recovered to 1 event, got %+v len=%d err=%v", rec, len(evs), err)
	}

	// Cover working-tree git mv (R) and git rm (D) inside applyPorcelainEntry / BuildSourceManifest.
	mvDir := t.TempDir()
	execCmd(t, mvDir, "git", "init")
	execCmd(t, mvDir, "git", "config", "user.email", "t@r.dev")
	execCmd(t, mvDir, "git", "config", "user.name", "T")
	writeFile(t, filepath.Join(mvDir, "a.go"), "package main\n")
	writeFile(t, filepath.Join(mvDir, "b.go"), "package main\n")
	execCmd(t, mvDir, "git", "add", "-A")
	execCmd(t, mvDir, "git", "commit", "-m", "init")
	mvGC, err := NewGitClient(ctx, mvDir)
	if err != nil {
		t.Fatal(err)
	}
	mvBase, err := mvGC.RevParse(ctx, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	execCmd(t, mvDir, "git", "mv", "a.go", "a2.go")
	execCmd(t, mvDir, "git", "rm", "b.go")
	if wm, err := BuildSourceManifest(ctx, ManifestReq{
		Git: mvGC, BaseSHA: mvBase, ServiceRelDir: ".", AllowedRepoGlobs: []string{"*.go"},
	}); err != nil || len(wm.Entries) < 2 {
		t.Fatalf("expected staged R/D manifest entries, got %+v %v", wm, err)
	}

	// Cover LoadOrRecover on empty run dir + unmarshalable AppendEvent payload.
	stEmpty, err := OpenRunStore(mvDir, "empty-run")
	if err != nil {
		t.Fatal(err)
	}
	if rec, evs, err := stEmpty.LoadOrRecover(); err != nil || rec.RunID != "empty-run" || len(evs) != 0 {
		t.Fatalf("expected empty run LoadOrRecover, got %+v %v %v", rec, len(evs), err)
	}
	if _, err := stEmpty.AppendEvent("BAD", make(chan int)); err == nil {
		t.Fatal("expected marshal error on chan payload")
	}
	// Restore state from existing events when events.jsonl has a trailing non-JSON line after \n.
	evE := filepath.Join(stEmpty.RunDir, "events.jsonl")
	if _, err := stEmpty.AppendEvent("RUN_STARTED", map[string]any{"schema_version": 1, "run_id": "empty-run", "base_sha": "abcdef123456", "slug": "empty-run", "tier": 1, "status": "RUNNING"}); err != nil {
		t.Fatal(err)
	}
	rawE, err := os.ReadFile(evE)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(evE, append(rawE, []byte("{bad-complete}\n")...), FilePerm); err != nil {
		t.Fatal(err)
	}
	if _, _, err := stEmpty.LoadOrRecover(); err == nil {
		t.Fatal("expected ErrStateLedgerCorrupted on bad complete line with newline")
	}
}

func TestOpenRunStoreRejectsPathTraversal(t *testing.T) {
	t.Setenv("RTAM_HOME", t.TempDir())
	repo := t.TempDir()
	for _, bad := range []string{"", ".", "..", "../escape", "a/b", `a\b`} {
		if _, err := OpenRunStore(repo, bad); err == nil {
			t.Fatalf("OpenRunStore accepted invalid runID %q", bad)
		}
		if _, err := OpenExistingRunStore(repo, bad); err == nil {
			t.Fatalf("OpenExistingRunStore accepted invalid runID %q", bad)
		}
	}
}
