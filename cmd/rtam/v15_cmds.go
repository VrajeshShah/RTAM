package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rtam-dev/rtam/internal/engine"
	"github.com/rtam-dev/rtam/internal/state"
)

func isInteractiveTTY(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && (fi.Mode()&os.ModeCharDevice) != 0
}

func cmdApproveBreaking(ctx context.Context, args []string) error {
	fsFlags := flag.NewFlagSet("approve-breaking", flag.ContinueOnError)
	runID := fsFlags.String("run-id", "", "run ID")
	scope := fsFlags.String("scope", "both", "sql_migrations|contract_diffs|both")
	reason := fsFlags.String("reason", "", "non-empty reason why the breaking change is safe/intended")
	root := fsFlags.String("root", "", "service directory override")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	if *runID == "" {
		return errors.New("--run-id is required")
	}
	if strings.TrimSpace(*reason) == "" {
		return errors.New("BREAKING_REASON_REQUIRED: --reason must be non-empty")
	}
	if !isInteractiveTTY(os.Stdin) {
		return errors.New("NON_INTERACTIVE_TTY: `rtam run approve-breaking` requires an interactive terminal (agents cannot self-approve)")
	}
	eng, err := loadEngineForRun(ctx, *root, *runID, false)
	if err != nil {
		return err
	}
	store, err := state.OpenExistingRunStore(eng.Git.RepoRoot, *runID)
	if err != nil {
		return err
	}
	st, _, err := store.LoadOrRecover()
	if err != nil {
		return err
	}
	if len(st.PendingBreakingFindings) == 0 {
		return errors.New("NO_PENDING_BREAKING_CHANGES: run `rtam run full` first")
	}
	if err := promptBreakingApproval(st.PendingBreakingFindings, *scope); err != nil {
		return err
	}
	actor := os.Getenv("USER")
	if actor == "" {
		actor = "local-user"
	}
	resp, err := eng.ApproveBreaking(ctx, *runID, *scope, *reason, actor)
	if err != nil {
		return err
	}
	return printJSON(resp)
}

func promptBreakingApproval(findings []state.BreakingWaiver, scope string) error {
	fmt.Println("Pending breaking changes awaiting waiver:")
	for _, f := range findings {
		if scope != "both" && f.Scope != scope {
			continue
		}
		fmt.Printf("  - [%s] %s (fp=%s)\n    %s\n", f.Scope, f.FilePath, f.Fingerprint, f.Summary)
	}
	fmt.Print("Type APPROVE to waive the listed finding(s) for this exact file digest: ")
	line, rerr := bufio.NewReader(os.Stdin).ReadString('\n')
	if rerr != nil || strings.TrimSpace(line) != "APPROVE" {
		return errors.New("breaking-change approval aborted")
	}
	return nil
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
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	absRoot, err := filepath.Abs(*root)
	if err != nil {
		return err
	}
	var citations []string
	for _, part := range strings.Split(*cite, ",") {
		if t := strings.TrimSpace(part); t != "" {
			citations = append(citations, t)
		}
	}
	path, err := engine.AddWikiEntry(ctx, absRoot, *topic, *title, *body, citations)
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
	reason := fsFlags.String("reason", "", "optional reason logged in SCOPE_EXPANDED")
	root := fsFlags.String("root", "", "service directory override")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	if *runID == "" || strings.TrimSpace(*filesFlag) == "" {
		return errors.New("--run-id and --files are required")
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
	for _, g := range rep.SlowestGates {
		fmt.Printf("  slowest gate: %s p50=%dms max=%dms (runs=%d)\n", g.Gate, g.P50MS, g.MaxMS, g.Runs)
	}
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
	if dig.WikiIndex != "" {
		fmt.Printf("wiki (%s):\n%s\n", dig.WikiID, dig.WikiIndex)
	}
	if len(dig.SlowestGates) > 0 {
		fmt.Printf("slowest: %s\n", strings.Join(dig.SlowestGates, ", "))
	}
	return nil
}
