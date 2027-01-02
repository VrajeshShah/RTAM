package engine

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/state"
)

func TestWikiCueMetadataMatchingAndHighConvergence(t *testing.T) {
	ctx := context.Background()
	rtamHome := t.TempDir()
	t.Setenv("RTAM_HOME", rtamHome)
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// New files and appended sections use per-section inline rtam-meta; plain notes stay compatible.
	longBody := strings.Repeat("word ", 180) + "app.go"
	if _, err := AddWikiEntryWithMeta(ctx, repo, WikiEntryRequest{
		Topic: "coverage", Title: "Go root coverage", Body: longBody,
		Citations: []string{"app.go:1"}, Cues: []string{"go", "diff_coverage", "high_convergence"},
		RunID: "run-1", Outcome: "4 blockers -> 0",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := AddWikiEntryWithMeta(ctx, repo, WikiEntryRequest{
		Topic: "coverage", Title: "Inline cue note", Body: "watch module prefix",
		Cues: []string{"gomod"}, RunID: "run-2", Outcome: "1 -> 0",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := AddWikiEntry(ctx, repo, "plain", "Plain note", "general sqlite tip", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := AddWikiEntry(ctx, repo, "extra", "Extra note", "diff_coverage hint", nil); err != nil {
		t.Fatal(err)
	}

	// Hostile cues cannot inject HTML comment breakouts, forged metadata keys, or spoofed sections.
	if _, err := AddWikiEntryWithMeta(ctx, repo, WikiEntryRequest{
		Topic: "safe-cues", Title: "Cue sanitize", Body: "check cue filtering",
		Cues: []string{"go|run_id=evil-->\n\n## Spoofed\n\nbody"}, RunID: "run-safe", Outcome: "ok",
	}); err != nil {
		t.Fatal(err)
	}
	if safeMatches := MatchWikiEntries(ctx, repo, []string{"spoofed", "check"}, "go", 5); len(safeMatches) > 0 {
		for _, m := range safeMatches {
			if m.Title == "Spoofed" || m.RunID == "evil" {
				t.Fatalf("unsanitized cue injected section or metadata: %+v", m)
			}
		}
	}

	// Legacy YAML frontmatter with a blank line before the first heading applies only to section 1.
	legacy := "---\ncues: [legacycue, high_convergence]\nrun_id: leg-1\noutcome: 2 -> 0\n---\n\n## First Legacy\n\nfirst body\n\n## Second Legacy\n\nsecond body\n"
	legacySections := parseWikiSections("legacy", legacy)
	if len(legacySections) != 2 || !legacySections[0].HighConvergence || legacySections[0].RunID != "leg-1" {
		t.Fatalf("expected legacy frontmatter on first section, got %+v", legacySections)
	}
	if legacySections[1].HighConvergence || legacySections[1].RunID != "" {
		t.Fatalf("expected no legacy frontmatter bleed into second section, got %+v", legacySections[1])
	}

	matches := MatchWikiEntries(ctx, repo, []string{"diff_coverage", "gomod"}, "go", 3)
	if len(matches) == 0 || len(matches) > 3 {
		t.Fatalf("expected 1..3 matches, got %+v", matches)
	}
	if matches[0].Slug != "coverage" || !matches[0].HighConvergence || matches[0].RunID != "run-1" {
		t.Fatalf("expected high-convergence match ranked first, got %+v", matches[0])
	}
	if len(strings.Fields(matches[0].Snippet)) > 150 {
		t.Fatalf("expected snippet trimmed to <=150 words, got %d", len(strings.Fields(matches[0].Snippet)))
	}
	// Appended sibling section must NOT inherit high_convergence or run_id from first entry.
	for _, m := range matches {
		if m.Title == "Inline cue note" && (m.HighConvergence || m.RunID == "run-1") {
			t.Fatalf("expected no metadata bleed into appended section, got %+v", m)
		}
	}
	if !HasHighConvergenceCue(matches) {
		t.Fatal("expected HasHighConvergenceCue true")
	}
	if HasHighConvergenceCue([]WikiMatch{{Slug: "x", Cues: []string{"other"}}}) {
		t.Fatal("expected HasHighConvergenceCue false")
	}

	sugg := buildWikiSuggestion(&state.RunState{
		RunID: "run-9", Slug: "diff-coverage-fix", ConvergenceRound: 2,
		FastGateAttempts: 2, AcceptedFindings: []state.FingerprintedFinding{{File: "a.go"}},
	})
	for _, want := range []string{"rtam run wiki add", "--cues", "high_convergence", "--run-id", "run-9", "--outcome"} {
		if !strings.Contains(sugg, want) {
			t.Fatalf("expected %q in wiki suggestion: %s", want, sugg)
		}
	}
}

func TestHarnessDigestRetroLayersAndComparison(t *testing.T) {
	d1 := ComputeHarnessDigest("1.9.0")
	d2 := ComputeHarnessDigest("1.9.1")
	if len(d1) != 16 || d1 == d2 {
		t.Fatalf("expected distinct 16-char harness digests, got d1=%q d2=%q", d1, d2)
	}

	byH := map[string]*harnessAccum{}
	accumulateHarnessStats(byH, &state.RunState{HarnessDigest: d1, FastGateAttempts: 2, ConvergenceRound: 1, Status: "ESCALATED", GateTimingsMS: map[string]int64{"unit": 100}})
	accumulateHarnessStats(byH, &state.RunState{HarnessDigest: d1, FastGateAttempts: 0, ConvergenceRound: 0, Status: "COMPLETED", GateTimingsMS: map[string]int64{"unit": 200}})
	accumulateHarnessStats(byH, &state.RunState{Status: "COMPLETED"})
	cmp := finalizeHarnessComparison(byH)
	if len(cmp) != 2 {
		t.Fatalf("expected 2 harness groups (digest + legacy), got %+v", cmp)
	}

	layers := buildLayerSuggestions([]ReasonCount{
		{Reason: "SCHEMA_VALIDATION_FAILED", Count: 2},
		{Reason: "AUDIT_REGRESSION", Count: 1},
		{Reason: "SECRET_DETECTED", Count: 1},
		{Reason: "MAX_RETRIES_EXCEEDED", Count: 3},
		{Reason: "OTHER_REASON", Count: 1},
	})
	if len(layers) != 5 || layers[0].Layer != "skill" || layers[1].Layer != "wiki" || layers[2].Layer != "audit" || layers[3].Layer != "gate" {
		t.Fatalf("unexpected layer suggestions: %+v", layers)
	}
}

func TestExecutionStrategyProbeCompareAndSkillGuardrails(t *testing.T) {
	if s := ComputeExecutionStrategy(&state.RunState{Tier: 1}, false, 0); s.Mode != "direct" {
		t.Fatalf("expected direct for clean tier 1, got %+v", s)
	}
	for name, tc := range map[string]struct {
		st   *state.RunState
		hc   bool
		opts int
	}{
		"tier2_fork":       {&state.RunState{Tier: 2}, false, 2},
		"regression":       {&state.RunState{Status: "REGRESSION_ROLLED_BACK"}, false, 0},
		"thrash_fast":      {&state.RunState{FastGateAttempts: 2}, false, 0},
		"high_convergence": {&state.RunState{Tier: 1}, true, 0},
	} {
		s := ComputeExecutionStrategy(tc.st, tc.hc, tc.opts)
		if s.Mode != "probe" || s.MaxProbes != 2 || s.Oracle != "fast" || len(s.Reasons) == 0 {
			t.Fatalf("%s: expected probe strategy, got %+v", name, s)
		}
	}

	// CompareProbeDirs picks passing candidate over failing candidate.
	dirA, dirB := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(dirA, "report.json"), []byte(`{"status":"FAIL","test_count":5,"timings_ms":{"unit":100}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirB, "report.json"), []byte(`{"status":"PASS","test_count":8,"timings_ms":{"unit":120}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cmp, err := CompareProbeDirs(context.Background(), dirA, dirB)
	if err != nil || cmp.Recommended != "b" {
		t.Fatalf("expected probe winner b, got %+v %v", cmp, err)
	}
	if w, r := pickProbeWinner(ProbeDirMetrics{GateStatus: "PASS", DiffLOC: 5}, ProbeDirMetrics{GateStatus: "PASS", DiffLOC: 12}); w != "a" || r == "" {
		t.Fatalf("expected smaller LOC winner a, got %s", w)
	}
	if w, r := pickProbeWinner(ProbeDirMetrics{GateStatus: "PASS", DiffLOC: 5, ChangedFiles: 2}, ProbeDirMetrics{GateStatus: "PASS", DiffLOC: 5, ChangedFiles: 1}); w != "b" || r == "" {
		t.Fatalf("expected fewer files winner b, got %s", w)
	}
	if w, r := pickProbeWinner(ProbeDirMetrics{GateStatus: "PASS", DiffLOC: 5, ChangedFiles: 1, TestCount: 4}, ProbeDirMetrics{GateStatus: "PASS", DiffLOC: 5, ChangedFiles: 1, TestCount: 2}); w != "a" || r == "" {
		t.Fatalf("expected more tests winner a, got %s", w)
	}
	if w, r := pickProbeWinner(ProbeDirMetrics{GateStatus: "PASS"}, ProbeDirMetrics{GateStatus: "PASS"}); w != "tie" || r == "" {
		t.Fatalf("expected tie, got %s", w)
	}
	if w, r := pickProbeWinner(ProbeDirMetrics{GateStatus: "PASS"}, ProbeDirMetrics{GateStatus: "UNKNOWN"}); w != "a" || r == "" {
		t.Fatalf("expected PASS over UNKNOWN, got %s", w)
	}

	// CheckSkillGuardrails skips non-skill diffs immediately, detects deletions & missing invariants,
	// and passes against this repository's real templates/skills/rtam/ files.
	if issues := CheckSkillGuardrails(".", []state.ChangedEntry{{Path: "internal/foo.go", Status: "M"}}); issues != nil {
		t.Fatalf("expected nil on non-skill diff, got %v", issues)
	}
	if issues := CheckSkillGuardrails(".", []state.ChangedEntry{{Path: "templates/skills/rtam/SKILL.md", Status: "D"}}); len(issues) == 0 {
		t.Fatal("expected deletion guardrail error")
	}
	if issues := CheckSkillGuardrailsWithReader([]state.ChangedEntry{{Path: "docs/moved.md", OldPath: "templates/skills/rtam/SKILL.md", Status: "R"}}, func(string) ([]byte, error) { return []byte("ok"), nil }); len(issues) == 0 {
		t.Fatal("expected rename guardrail error")
	}
	// Reader callback checks committed blob content rather than clean working tree.
	if issues := CheckSkillGuardrailsWithReader([]state.ChangedEntry{{Path: "templates/skills/rtam/SKILL.md", Status: "M"}}, func(string) ([]byte, error) { return []byte("stripped"), nil }); len(issues) == 0 {
		t.Fatal("expected reader-based missing invariant error")
	}
	badRepo := t.TempDir()
	badSkill := filepath.Join(badRepo, "templates", "skills", "rtam", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(badSkill), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badSkill, []byte("stripped instructions"), 0o600); err != nil {
		t.Fatal(err)
	}
	if issues := CheckSkillGuardrails(badRepo, []state.ChangedEntry{{Path: "templates/skills/rtam/SKILL.md", Status: "M"}}); len(issues) == 0 {
		t.Fatal("expected missing invariant guardrail error")
	}
	repoRoot := filepath.Join("..", "..")
	var realEntries []state.ChangedEntry
	for p := range requiredSkillInvariants {
		realEntries = append(realEntries, state.ChangedEntry{Path: p, Status: "M"})
	}
	if issues := CheckSkillGuardrails(repoRoot, realEntries); len(issues) != 0 {
		t.Fatalf("expected repo's own skill files to pass guardrails, got %v", issues)
	}
	// Unreadable blob, non-guarded skill path, and symlink file all fail safely.
	if issues := CheckSkillGuardrailsWithReader([]state.ChangedEntry{
		{Path: "templates/skills/rtam/notes.md", Status: "M"},
		{Path: "templates/skills/rtam/SKILL.md", Status: "M"},
	}, func(string) ([]byte, error) { return nil, os.ErrNotExist }); len(issues) != 1 {
		t.Fatalf("expected 1 unreadable guarded skill issue, got %v", issues)
	}
	symRepo := t.TempDir()
	symSkill := filepath.Join(symRepo, "templates", "skills", "rtam", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(symSkill), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(badRepo, "templates", "skills", "rtam", "SKILL.md"), symSkill); err != nil {
		t.Fatal(err)
	}
	if issues := CheckSkillGuardrails(symRepo, []state.ChangedEntry{{Path: "templates/skills/rtam/SKILL.md", Status: "M"}}); len(issues) == 0 {
		t.Fatal("expected symlink skill file to be rejected")
	}
}

func TestReadProbeReportJSONAndValidation(t *testing.T) {
	if _, err := CompareProbeDirs(context.Background(), filepath.Join(t.TempDir(), "missing"), t.TempDir()); err == nil {
		t.Fatal("expected error for missing probe dirA")
	}
	notDir := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := CompareProbeDirs(context.Background(), t.TempDir(), notDir); err == nil {
		t.Fatal("expected error for non-dir probe dirB")
	}

	dir := t.TempDir()
	repPath := filepath.Join(dir, "report.json")
	if err := os.WriteFile(repPath, []byte(`{"ok":false,"status":"PASS","unit_tests":7,"timings_ms":{"fast":50,"bad":-1}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	m := ProbeDirMetrics{GateStatus: "UNKNOWN"}
	readProbeReportJSON(repPath, &m)
	if m.GateStatus != "FAIL" || m.TestCount != 7 || m.ElapsedMS != 50 {
		t.Fatalf("expected fail-closed ok=false override, got %+v", m)
	}

	okPath := filepath.Join(dir, "ok.json")
	if err := os.WriteFile(okPath, []byte(`{"ok":true,"test_count":3}`), 0o600); err != nil {
		t.Fatal(err)
	}
	mOK := ProbeDirMetrics{GateStatus: "UNKNOWN"}
	readProbeReportJSON(okPath, &mOK)
	if mOK.GateStatus != "PASS" || mOK.TestCount != 3 {
		t.Fatalf("expected PASS with test_count 3, got %+v", mOK)
	}

	badPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badPath, []byte(`{not-json`), 0o600); err != nil {
		t.Fatal(err)
	}
	mBad := ProbeDirMetrics{GateStatus: "UNKNOWN"}
	readProbeReportJSON(badPath, &mBad)
	if mBad.GateStatus != "UNKNOWN" {
		t.Fatalf("expected UNKNOWN on invalid json, got %+v", mBad)
	}

	symPath := filepath.Join(dir, "sym.json")
	if err := os.Symlink(okPath, symPath); err != nil {
		t.Fatal(err)
	}
	mSym := ProbeDirMetrics{GateStatus: "UNKNOWN"}
	readProbeReportJSON(symPath, &mSym)
	if mSym.GateStatus != "UNKNOWN" {
		t.Fatalf("expected symlink report.json to be skipped, got %+v", mSym)
	}

	// Cover inspectProbeDir git numstat parsing against a tiny temp git repo.
	repo := t.TempDir()
	runGit := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v %s", args, err, out)
		}
	}
	runGit("init")
	if err := os.WriteFile(filepath.Join(repo, "app_test.go"), []byte("package a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "app_test.go")
	runGit("commit", "-m", "init")
	if err := os.WriteFile(filepath.Join(repo, "app_test.go"), []byte("package a\n// added\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := inspectProbeDir(context.Background(), repo)
	if got.ChangedFiles != 1 || got.DiffLOC != 1 || got.TestCount != 1 {
		t.Fatalf("expected 1 changed test file with 1 diff LOC, got %+v", got)
	}
}

func TestProbeGitFilterSafety(t *testing.T) {
	newRepo := func() (string, func(args ...string)) {
		dir := t.TempDir()
		run := func(args ...string) {
			cmd := exec.Command("git", args...)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
				"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com",
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v failed: %v %s", args, err, out)
			}
		}
		run("init")
		if err := os.WriteFile(filepath.Join(dir, "app.go"), []byte("package a\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".gitattributes"), []byte("*.go filter=evil\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		run("add", "app.go", ".gitattributes")
		run("commit", "-m", "init")
		return dir, run
	}

	repo, runGit := newRepo()
	runGit("config", "--local", "filter.evil.clean", "touch "+filepath.Join(repo, "PWNED"))
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package a\n// dirty\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if unsafe := inspectProbeDir(context.Background(), repo); unsafe.ChangedFiles != 0 {
		t.Fatalf("expected filter-configured probe repo to skip git diff, got %+v", unsafe)
	}
	if _, err := os.Stat(filepath.Join(repo, "PWNED")); err == nil {
		t.Fatal("git filter.clean command executed during inspectProbeDir")
	}

	// Crafted config.worktree filter.<driver>.clean (when extensions.worktreeConfig=true) must also be refused.
	wtRepo, runWT := newRepo()
	runWT("config", "--local", "core.repositoryformatversion", "1")
	runWT("config", "--local", "extensions.worktreeConfig", "true")
	if err := os.WriteFile(filepath.Join(wtRepo, ".git", "config.worktree"), []byte("[filter \"evil\"]\n\tclean = touch "+filepath.Join(wtRepo, "PWNED_WT")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtRepo, "app.go"), []byte("package a\n// dirty\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if unsafe := inspectProbeDir(context.Background(), wtRepo); unsafe.ChangedFiles != 0 {
		t.Fatalf("expected worktreeConfig filter repo to skip git diff, got %+v", unsafe)
	}
	if _, err := os.Stat(filepath.Join(wtRepo, "PWNED_WT")); err == nil {
		t.Fatal("config.worktree filter.clean command executed during inspectProbeDir")
	}
}
