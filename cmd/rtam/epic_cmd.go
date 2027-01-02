package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/rtam-dev/rtam/internal/epic"
	"github.com/rtam-dev/rtam/internal/state"
)

func cmdEpic(_ context.Context, args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printEpicUsage()
		return nil
	}
	steps := map[string]func([]string) error{
		"start":    cmdEpicStart,
		"list":     cmdEpicList,
		"plan":     cmdEpicPlan,
		"next":     cmdEpicNext,
		"bind":     cmdEpicBind,
		"check":    cmdEpicCheck,
		"status":   cmdEpicStatus,
		"complete": cmdEpicComplete,
		"evidence": cmdEpicEvidence,
	}
	if fn, ok := steps[args[0]]; ok {
		return fn(args[1:])
	}
	return fmt.Errorf("unknown epic step %q (run `rtam epic help`)", args[0])
}

func printEpicUsage() {
	fmt.Fprintln(os.Stderr, `rtam epic <step> [flags] — durable single-repo & cross-repo milestone queue

  start     Create an epic under ~/.rtam/epics/<epic_id>/epic.json (defaults --repos to cwd)
  list      List all epics with slug, title, progress, and active run_id
  plan      Add a milestone to an epic (accepts epic_id or slug)
  next      Print the next runnable PENDING milestone
  bind      Bind an active run_id to a milestone for restart recovery
  check     Validate dependency graph, cycles, repo paths, and contracts
  status    Show epic progress as text or JSON
  complete  Mark a milestone COMPLETED with run ID, commit SHA, and evidence
  evidence  Export combined rollout markdown`)
}

func cmdEpicStart(args []string) error {
	fs := flag.NewFlagSet("epic start", flag.ContinueOnError)
	slug := fs.String("slug", "", "kebab-case epic slug")
	title := fs.String("title", "", "short human-readable epic title")
	repos := fs.String("repos", "", "comma-separated repo names or absolute paths (defaults to current repo)")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	repoList := splitCSV(*repos)
	if len(repoList) == 0 {
		if cwd, err := os.Getwd(); err == nil && cwd != "" {
			repoList = []string{cwd}
		}
	}
	ep, path, err := epic.Create(*slug, *title, repoList)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(map[string]any{"ok": true, "epic_id": ep.EpicID, "path": path, "epic": ep})
	}
	fmt.Printf("Created epic %s (slug=%s) at %s\n", ep.EpicID, ep.Slug, path)
	return nil
}

func cmdEpicList(args []string) error {
	fs := flag.NewFlagSet("epic list", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	items, err := epic.List()
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(map[string]any{"ok": true, "epics": items})
	}
	if len(items) == 0 {
		fmt.Println("No epics found.")
		return nil
	}
	for _, it := range items {
		line := fmt.Sprintf("%s  slug=%s  progress=%d/%d", it.EpicID, it.Slug, it.Done, it.Total)
		if it.Title != "" {
			line += fmt.Sprintf("  title=%q", it.Title)
		}
		if it.ActiveRunID != "" {
			line += "  active_run=" + it.ActiveRunID
		}
		if it.NextID != "" {
			line += "  next=" + it.NextID
		}
		fmt.Println(line)
	}
	return nil
}

func cmdEpicBind(args []string) error {
	fs := flag.NewFlagSet("epic bind", flag.ContinueOnError)
	epicID := fs.String("epic-id", "", "epic id or slug")
	id := fs.String("id", "", "milestone id")
	runID := fs.String("run-id", "", "active RTAM run id")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ep, err := epic.Resolve(strings.TrimSpace(*epicID))
	if err != nil {
		return err
	}
	if err := ep.SetActiveRun(strings.TrimSpace(*id), strings.TrimSpace(*runID)); err != nil {
		return err
	}
	if _, err := epic.Save(ep); err != nil {
		return err
	}
	fmt.Printf("Bound run %s to milestone %s in epic %s\n", strings.TrimSpace(*runID), strings.TrimSpace(*id), ep.EpicID)
	return nil
}

func cmdEpicPlan(args []string) error {
	fs := flag.NewFlagSet("epic plan", flag.ContinueOnError)
	epicID := fs.String("epic-id", "", "epic identifier")
	id := fs.String("id", "", "milestone id (e.g. M1)")
	title := fs.String("title", "", "milestone title")
	repo := fs.String("repo", "", "target repo name or absolute path")
	serviceDir := fs.String("service-dir", "", "optional subdirectory inside repo")
	dependsOn := fs.String("depends-on", "", "comma-separated prerequisite milestone ids")
	contracts := fs.String("contracts", "", "comma-separated shared contract file paths")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ep, err := epic.Resolve(strings.TrimSpace(*epicID))
	if err != nil {
		return err
	}
	m := epic.Milestone{
		ID:         strings.TrimSpace(*id),
		Title:      strings.TrimSpace(*title),
		Repo:       strings.TrimSpace(*repo),
		ServiceDir: strings.TrimSpace(*serviceDir),
		DependsOn:  splitCSV(*dependsOn),
		Contracts:  splitCSV(*contracts),
	}
	if err := ep.AddMilestone(m); err != nil {
		return err
	}
	if _, err := epic.Save(ep); err != nil {
		return err
	}
	fmt.Printf("Added milestone %s to epic %s\n", m.ID, ep.EpicID)
	return nil
}

func cmdEpicNext(args []string) error {
	fs := flag.NewFlagSet("epic next", flag.ContinueOnError)
	epicID := fs.String("epic-id", "", "epic identifier")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ep, err := epic.Resolve(strings.TrimSpace(*epicID))
	if err != nil {
		return err
	}
	next := ep.NextRunnable()
	if *jsonOut {
		return printJSON(map[string]any{"ok": true, "epic_id": ep.EpicID, "next": next})
	}
	if next == nil {
		fmt.Println("No runnable milestones remaining.")
		return nil
	}
	fmt.Printf("%s: %s (%s)\n", next.ID, next.Title, next.Repo)
	return nil
}

func cmdEpicCheck(args []string) error {
	fs := flag.NewFlagSet("epic check", flag.ContinueOnError)
	epicID := fs.String("epic-id", "", "epic identifier")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ep, err := epic.Resolve(strings.TrimSpace(*epicID))
	if err != nil {
		return err
	}
	issues := ep.CheckConsistency()
	if *jsonOut {
		if err := printJSON(map[string]any{"ok": len(issues) == 0, "epic_id": ep.EpicID, "issues": issues}); err != nil {
			return err
		}
	} else {
		printEpicCheckText(ep.EpicID, issues)
	}
	if len(issues) > 0 {
		return errors.New("EPIC_CHECK_FAILED")
	}
	return nil
}

func printEpicCheckText(epicID string, issues []string) {
	if len(issues) == 0 {
		fmt.Printf("Epic %s consistency: OK\n", epicID)
		return
	}
	fmt.Printf("Epic %s consistency: %d issue(s)\n", epicID, len(issues))
	for _, iss := range issues {
		fmt.Printf("  - %s\n", iss)
	}
}

func cmdEpicStatus(args []string) error {
	fs := flag.NewFlagSet("epic status", flag.ContinueOnError)
	epicID := fs.String("epic-id", "", "epic identifier")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ep, err := epic.Resolve(strings.TrimSpace(*epicID))
	if err != nil {
		return err
	}
	if *jsonOut {
		raw, err := json.MarshalIndent(ep, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(raw))
		return nil
	}
	fmt.Print(ep.RenderEvidenceMarkdown())
	return nil
}

func cmdEpicComplete(args []string) error {
	fs := flag.NewFlagSet("epic complete", flag.ContinueOnError)
	epicID := fs.String("epic-id", "", "epic identifier")
	id := fs.String("id", "", "milestone id")
	runID := fs.String("run-id", "", "completed RTAM run id")
	commitSHA := fs.String("commit", "", "commit SHA")
	evidenceFile := fs.String("evidence", "", "path to pr-evidence.md")
	force := fs.Bool("force", false, "skip verifying run status, commit SHA, and evidence file existence")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ep, err := epic.Resolve(strings.TrimSpace(*epicID))
	if err != nil {
		return err
	}
	mID := strings.TrimSpace(*id)
	rID := strings.TrimSpace(*runID)
	sha := strings.TrimSpace(*commitSHA)
	ev := strings.TrimSpace(*evidenceFile)
	if !*force {
		if err := verifyEpicMilestoneCompletion(ep, mID, rID, sha, ev); err != nil {
			return err
		}
	}
	if err := ep.Complete(mID, rID, sha, ev); err != nil {
		return err
	}
	if _, err := epic.Save(ep); err != nil {
		return err
	}
	fmt.Printf("Completed milestone %s in epic %s\n", mID, ep.EpicID)
	return nil
}

func verifyEpicMilestoneCompletion(ep *epic.Epic, mID, runID, commitSHA, evidenceFile string) error {
	if evidenceFile != "" {
		if _, err := os.Stat(evidenceFile); err != nil {
			return fmt.Errorf("EPIC_EVIDENCE_MISSING: %s does not exist (pass --force to override)", evidenceFile)
		}
	}
	if runID == "" {
		return errors.New("EPIC_RUN_REQUIRED: --run-id is required (pass --force to complete without verifying a run)")
	}
	repoPath := ""
	for _, m := range ep.Milestones {
		if m.ID == mID {
			repoPath = m.Repo
			break
		}
	}
	if repoPath == "" {
		return nil
	}
	store, err := state.OpenExistingRunStore(repoPath, runID)
	if err != nil {
		return fmt.Errorf("EPIC_RUN_NOT_FOUND: %s for %s (pass --force to override): %w", runID, repoPath, err)
	}
	st, _, err := store.LoadOrRecover()
	if err != nil {
		return err
	}
	if st.Status != "COMPLETED" {
		return fmt.Errorf("EPIC_RUN_NOT_COMPLETED: run %s status is %s (expected COMPLETED)", runID, st.Status)
	}
	return checkEpicCommitMatch(runID, st.CommitSHA, commitSHA)
}

func checkEpicCommitMatch(runID, recorded, got string) error {
	if got == "" || recorded == "" {
		return nil
	}
	if len(got) < 7 {
		return fmt.Errorf("EPIC_COMMIT_TOO_SHORT: commit SHA %q must be at least 7 chars", got)
	}
	if !strings.HasPrefix(recorded, got) && !strings.HasPrefix(got, recorded) {
		return fmt.Errorf("EPIC_COMMIT_MISMATCH: run %s recorded %s, got %s", runID, recorded, got)
	}
	return nil
}

func cmdEpicEvidence(args []string) error {
	fs := flag.NewFlagSet("epic evidence", flag.ContinueOnError)
	epicID := fs.String("epic-id", "", "epic identifier")
	outPath := fs.String("output", "", "optional output file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ep, err := epic.Resolve(strings.TrimSpace(*epicID))
	if err != nil {
		return err
	}
	md := ep.RenderEvidenceMarkdown()
	if strings.TrimSpace(*outPath) != "" {
		if err := os.WriteFile(strings.TrimSpace(*outPath), []byte(md), 0o600); err != nil {
			return err
		}
		fmt.Printf("Wrote epic evidence to %s\n", strings.TrimSpace(*outPath))
		return nil
	}
	fmt.Print(md)
	return nil
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
