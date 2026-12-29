package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/user"
	"strings"

	"github.com/rtam-dev/rtam/internal/state"
)

func cmdApprove(ctx context.Context, args []string) error {
	fsFlags := flag.NewFlagSet("approve", flag.ContinueOnError)
	runID := fsFlags.String("run-id", "", "run ID")
	approvalID := fsFlags.String("approval-id", "", "approval card ID (e.g. apr-123456)")
	reason := fsFlags.String("reason", "", "non-empty reason why this change is intended")
	root := fsFlags.String("root", "", "service directory override")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	if *runID == "" || *approvalID == "" {
		return errors.New("--run-id and --approval-id are required")
	}
	if strings.TrimSpace(*reason) == "" {
		return errors.New("APPROVAL_REASON_REQUIRED: --reason must be non-empty")
	}
	if !isInteractiveTTY(os.Stdin) {
		return errors.New("NON_INTERACTIVE_TTY: `rtam run approve` requires an interactive terminal (agents cannot self-approve)")
	}
	eng, err := loadEngineForRun(ctx, *root, *runID, false)
	if err != nil {
		return err
	}
	store, err := state.OpenExistingRunStore(eng.Git.RepoRoot, *runID)
	if err != nil {
		return err
	}
	unlock, err := store.Lock(false)
	if err != nil {
		return err
	}
	st, _, err := store.LoadOrRecover()
	unlock()
	if err != nil {
		return err
	}
	card, ok := findApprovalCard(st.PendingApprovals, *approvalID)
	if !ok {
		return fmt.Errorf("APPROVAL_NOT_FOUND: %q is not pending in run %s", *approvalID, *runID)
	}
	if err := promptUnifiedApproval(card); err != nil {
		return err
	}
	actor := currentOSActor()
	resp, err := eng.ApproveUnified(ctx, *runID, *approvalID, *reason, actor)
	if err != nil {
		return err
	}
	return printJSON(resp)
}

func currentOSActor() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	if envUser := os.Getenv("USER"); envUser != "" {
		return envUser
	}
	return "local-user"
}

func findApprovalCard(pending []state.ApprovalRequest, id string) (state.ApprovalRequest, bool) {
	for _, p := range pending {
		if p.ApprovalID == id {
			return p, true
		}
	}
	return state.ApprovalRequest{}, false
}

func promptUnifiedApproval(card state.ApprovalRequest) error {
	fmt.Printf("Approval Request %s (scope=%s, risk=%s)\n", card.ApprovalID, card.Scope, card.Risk)
	fmt.Printf("  problem:  %s\n", card.Problem)
	fmt.Printf("  detail:   %s\n", card.Description)
	fmt.Printf("  solution: %s\n", card.ProposedSolution)
	fmt.Printf("  digest:   %s\n", card.Digest)
	fmt.Print("Type APPROVE to authorize this exact digest: ")
	line, rerr := bufio.NewReader(os.Stdin).ReadString('\n')
	if rerr != nil || strings.TrimSpace(line) != "APPROVE" {
		return errors.New("approval aborted")
	}
	return nil
}
