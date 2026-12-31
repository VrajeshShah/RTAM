package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/user"
	"regexp"
	"strings"
	"unicode"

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
	fmt.Print(formatApprovalPrompt(card))
	line, rerr := bufio.NewReader(os.Stdin).ReadString('\n')
	if rerr != nil || strings.TrimSpace(line) != "APPROVE" {
		return errors.New("approval aborted")
	}
	return nil
}

var (
	termOSCRe = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	termDCSRe = regexp.MustCompile(`\x1b[P_^][^\x1b]*\x1b\\`)
	termCSIRe = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)
)

func sanitizeTerminalText(s string) string {
	s = termOSCRe.ReplaceAllString(s, "")
	s = termDCSRe.ReplaceAllString(s, "")
	s = termCSIRe.ReplaceAllString(s, "")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\t' {
			b.WriteRune(r)
			continue
		}
		if r == 0x1b || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func sanitizeTerminalLine(s string) string {
	return strings.NewReplacer("\n", " ", "\t", " ").Replace(sanitizeTerminalText(s))
}

func formatApprovalPrompt(card state.ApprovalRequest) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Approval Request %s (scope=%s, risk=%s)\n", sanitizeTerminalLine(card.ApprovalID), sanitizeTerminalLine(card.Scope), sanitizeTerminalLine(card.Risk))
	if d := card.Decision; d != nil {
		if d.Title != "" {
			fmt.Fprintf(&b, "  title:        %s\n", sanitizeTerminalLine(d.Title))
		}
		if d.Summary != "" && d.Summary != d.Title {
			fmt.Fprintf(&b, "  summary:      %s\n", sanitizeTerminalLine(d.Summary))
		}
		if d.WhyNeeded != "" {
			fmt.Fprintf(&b, "  why_needed:   %s\n", sanitizeTerminalLine(d.WhyNeeded))
		}
		if len(d.BlastRadius) > 0 {
			br := make([]string, len(d.BlastRadius))
			for i, p := range d.BlastRadius {
				br[i] = sanitizeTerminalLine(p)
			}
			fmt.Fprintf(&b, "  blast_radius: %s\n", strings.Join(br, ", "))
		}
		for _, ev := range d.Evidence {
			fmt.Fprintf(&b, "  evidence:     %s\n", sanitizeTerminalLine(ev))
		}
		for i, opt := range d.Options {
			rec := ""
			if opt.Recommended {
				rec = " [recommended]"
			}
			fmt.Fprintf(&b, "  option %d:     %s%s (risk=%s)\n", i+1, sanitizeTerminalLine(opt.Label), rec, sanitizeTerminalLine(opt.Risk))
			if len(opt.Pros) > 0 {
				fmt.Fprintf(&b, "    pros:       %s\n", sanitizeTerminalLine(strings.Join(opt.Pros, "; ")))
			}
			if len(opt.Cons) > 0 {
				fmt.Fprintf(&b, "    cons:       %s\n", sanitizeTerminalLine(strings.Join(opt.Cons, "; ")))
			}
			if opt.Command != "" {
				fmt.Fprintf(&b, "    cmd:        %s\n", sanitizeTerminalLine(opt.Command))
			}
		}
	} else {
		fmt.Fprintf(&b, "  problem:  %s\n", sanitizeTerminalLine(card.Problem))
		fmt.Fprintf(&b, "  detail:   %s\n", sanitizeTerminalText(card.Description))
		fmt.Fprintf(&b, "  solution: %s\n", sanitizeTerminalLine(card.ProposedSolution))
	}
	fmt.Fprintf(&b, "  digest:   %s\n", sanitizeTerminalLine(card.Digest))
	fmt.Fprint(&b, "Type APPROVE to authorize this exact digest: ")
	return b.String()
}
