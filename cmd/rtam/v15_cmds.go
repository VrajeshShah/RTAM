package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rtam-dev/rtam/internal/engine"
)

func isInteractiveTTY(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && (fi.Mode()&os.ModeCharDevice) != 0
}

func cmdWiki(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "show" {
		fsFlags := flag.NewFlagSet("wiki show", flag.ContinueOnError)
		root := fsFlags.String("root", ".", "repository root")
		jsonOut := fsFlags.Bool("json", false, "emit JSON")
		rest := args
		if len(rest) > 0 && rest[0] == "show" {
			rest = rest[1:]
		}
		if err := fsFlags.Parse(rest); err != nil {
			return err
		}
		absRoot, err := filepath.Abs(*root)
		if err != nil {
			return err
		}
		id, idx, err := engine.ReadWikiIndex(ctx, absRoot)
		if err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(map[string]any{"wiki_id": id, "index": idx})
		}
		fmt.Printf("wiki_id: %s\n%s", id, idx)
		return nil
	}
	switch args[0] {
	case "add":
		return cmdWikiAdd(ctx, args[1:])
	case "lint":
		return cmdWikiLint(ctx, args[1:])
	default:
		return fmt.Errorf("unknown wiki action %q (want show|add|lint)", args[0])
	}
}

func cmdWikiAdd(ctx context.Context, args []string) error {
	fsFlags := flag.NewFlagSet("wiki add", flag.ContinueOnError)
	root := fsFlags.String("root", ".", "repository root")
	topic := fsFlags.String("topic", "", "topic slug (e.g. sqlite, auth, smoke)")
	title := fsFlags.String("title", "", "short note title")
	body := fsFlags.String("body", "", "concise note body (<= 300 words)")
	cite := fsFlags.String("cite", "", "comma-separated file:line citations")
	cuesFlag := fsFlags.String("cues", "", "comma-separated cue tags (e.g. go,diff_coverage,high_convergence)")
	runID := fsFlags.String("run-id", "", "optional run ID providing evidence for this lesson")
	outcome := fsFlags.String("outcome", "", "optional outcome summary (e.g. 4 blockers -> 0)")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	absRoot, err := filepath.Abs(*root)
	if err != nil {
		return err
	}
	var citations, cues []string
	for _, part := range strings.Split(*cite, ",") {
		if t := strings.TrimSpace(part); t != "" {
			citations = append(citations, t)
		}
	}
	for _, part := range strings.Split(*cuesFlag, ",") {
		if t := strings.TrimSpace(part); t != "" {
			cues = append(cues, t)
		}
	}
	path, err := engine.AddWikiEntryWithMeta(ctx, absRoot, engine.WikiEntryRequest{
		Topic: *topic, Title: *title, Body: *body,
		Citations: citations, Cues: cues, RunID: *runID, Outcome: *outcome,
	})
	if err != nil {
		return err
	}
	fmt.Printf("saved wiki note: %s\n", path)
	return nil
}

func cmdWikiLint(ctx context.Context, args []string) error {
	fsFlags := flag.NewFlagSet("wiki lint", flag.ContinueOnError)
	root := fsFlags.String("root", ".", "repository root")
	jsonOut := fsFlags.Bool("json", false, "emit JSON")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	absRoot, err := filepath.Abs(*root)
	if err != nil {
		return err
	}
	issues := engine.LintWiki(ctx, absRoot)
	if *jsonOut {
		return printJSON(map[string]any{"ok": len(issues) == 0, "issues": issues})
	}
	if len(issues) == 0 {
		fmt.Println("wiki lint: OK (no issues)")
		return nil
	}
	for _, iss := range issues {
		fmt.Printf("  WARN: %s\n", iss)
	}
	return fmt.Errorf("wiki lint found %d issue(s)", len(issues))
}

func cmdScopeAdd(ctx context.Context, args []string) error {
	fsFlags := flag.NewFlagSet("scope-add", flag.ContinueOnError)
	runID := fsFlags.String("run-id", "", "run ID")
	filesFlag := fsFlags.String("files", "", "comma-separated file paths to add to target_files")
	reason := fsFlags.String("reason", "", "non-empty reason logged in SCOPE_EXPANDED and pr-evidence.md")
	root := fsFlags.String("root", "", "service directory override")
	_ = fsFlags.Bool("json", true, "emit JSON (default true)")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	if *runID == "" || strings.TrimSpace(*filesFlag) == "" || strings.TrimSpace(*reason) == "" {
		return errors.New("--run-id, --files, and --reason are required")
	}
	eng, err := loadEngineForRun(ctx, *root, *runID, false)
	if err != nil {
		return err
	}
	var files []string
	for _, p := range strings.Split(*filesFlag, ",") {
		if t := strings.TrimSpace(p); t != "" {
			files = append(files, t)
		}
	}
	resp, err := eng.ScopeAddWithReason(ctx, *runID, files, *reason)
	if err != nil {
		return err
	}
	return printJSON(resp)
}

func cmdRetro(ctx context.Context, args []string) error {
	fsFlags := flag.NewFlagSet("retro", flag.ContinueOnError)
	root := fsFlags.String("root", ".", "repository root")
	limit := fsFlags.Int("limit", 25, "max recent runs to aggregate")
	compareHarness := fsFlags.Bool("compare-harness", false, "print contrastive metrics grouped by harness_digest")
	jsonOut := fsFlags.Bool("json", false, "emit JSON")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	absRoot, err := filepath.Abs(*root)
	if err != nil {
		return err
	}
	rep, err := engine.BuildRetroReport(absRoot, *limit)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(rep)
	}
	fmt.Printf("RTAM Retro (%s): %d run(s) — %d completed, %d escalated, %d breaking waiver(s)\n",
		rep.RepoID, rep.TotalRuns, rep.Completed, rep.Escalated, rep.BreakingWaiversApproved)
	fmt.Printf("  attempts: fast=%d full=%d approvals=%d\n", rep.TotalFastAttempts, rep.TotalFullAttempts, rep.TotalApprovalsGranted)
	if rep.TotalNetLOC != 0 || rep.TotalLockfilesChanged != 0 {
		fmt.Printf("  diff: net_loc=%+d lockfiles_changed=%d\n", rep.TotalNetLOC, rep.TotalLockfilesChanged)
	}
	for _, r := range rep.TopReasons {
		fmt.Printf("  top escalation: %s (%d)\n", r.Reason, r.Count)
	}
	for _, s := range rep.LayerSuggestions {
		fmt.Printf("  layer hint [%s]: %s (%dx) -> %s\n", s.Layer, s.Reason, s.Count, s.Target)
	}
	for _, ts := range rep.TuningSuggestions {
		fmt.Printf("  tuning hint: %s\n", ts)
	}
	for _, e := range rep.StepEstimates {
		fmt.Printf("  step estimate [%s]: p50=%dms p50_tokens=%d out_tok_est=%d human=%t runs=%d\n",
			e.Stage, e.P50MS, e.P50Tokens, e.P50OutputTokensEst, e.HumanRequired, e.Runs)
	}
	for _, g := range rep.SlowestGates {
		fmt.Printf("  slowest gate: %s p50=%dms max=%dms (runs=%d)\n", g.Gate, g.P50MS, g.MaxMS, g.Runs)
	}
	if *compareHarness {
		for _, h := range rep.HarnessComparison {
			fmt.Printf("  harness %s: runs=%d avg_fast=%.2f avg_conv=%.2f esc_rate=%.0f%% avg_ms=%d\n",
				h.HarnessDigest, h.Runs, h.AvgFastRetries, h.AvgConvergenceRounds, h.EscalationRate*100, h.AvgWallClockMS)
		}
	}
	return nil
}

func cmdProbeCompare(ctx context.Context, args []string) error {
	fsFlags := flag.NewFlagSet("probe-compare", flag.ContinueOnError)
	dirA := fsFlags.String("a", "", "path to candidate probe directory A")
	dirB := fsFlags.String("b", "", "path to candidate probe directory B")
	jsonOut := fsFlags.Bool("json", false, "emit JSON")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*dirA) == "" || strings.TrimSpace(*dirB) == "" {
		return errors.New("--a and --b are required")
	}
	rep, err := engine.CompareProbeDirs(ctx, *dirA, *dirB)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(rep)
	}
	fmt.Printf("Probe Compare: recommended=%s (%s)\n", rep.Recommended, rep.Reason)
	fmt.Printf("  A (%s): status=%s diff_loc=%d files=%d tests=%d elapsed_ms=%d\n", rep.A.Dir, rep.A.GateStatus, rep.A.DiffLOC, rep.A.ChangedFiles, rep.A.TestCount, rep.A.ElapsedMS)
	fmt.Printf("  B (%s): status=%s diff_loc=%d files=%d tests=%d elapsed_ms=%d\n", rep.B.Dir, rep.B.GateStatus, rep.B.DiffLOC, rep.B.ChangedFiles, rep.B.TestCount, rep.B.ElapsedMS)
	return nil
}

func cmdContext(ctx context.Context, args []string) error {
	fsFlags := flag.NewFlagSet("context", flag.ContinueOnError)
	runID := fsFlags.String("run-id", "", "run ID")
	root := fsFlags.String("root", ".", "repository root")
	jsonOut := fsFlags.Bool("json", false, "emit JSON")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	if *runID == "" {
		return errors.New("--run-id is required")
	}
	absRoot, err := filepath.Abs(*root)
	if err != nil {
		return err
	}
	dig, err := engine.BuildRunContext(ctx, absRoot, *runID)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(dig)
	}
	fmt.Printf("run=%s slug=%s status=%s tier=%d criteria=%d targets=%s\n",
		dig.RunID, dig.Slug, dig.Status, dig.Tier, dig.CriteriaCount, strings.Join(dig.TargetFiles, ","))
	if dig.Goal != "" {
		fmt.Printf("goal: %s\n", dig.Goal)
	}
	for _, e := range dig.StepEstimates {
		fmt.Printf("step_estimate [%s]: p50=%dms p50_tokens=%d out_tok_est=%d human=%t runs=%d\n",
			e.Stage, e.P50MS, e.P50Tokens, e.P50OutputTokensEst, e.HumanRequired, e.Runs)
	}
	if dig.WikiIndex != "" {
		fmt.Printf("wiki (%s):\n%s\n", dig.WikiID, dig.WikiIndex)
	}
	if len(dig.SlowestGates) > 0 {
		fmt.Printf("slowest: %s\n", strings.Join(dig.SlowestGates, ", "))
	}
	return nil
}
