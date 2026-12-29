package main

import (
	"context"
	"errors"
	"flag"
	"os"
	"os/user"
)

func cmdResume(ctx context.Context, args []string) error {
	fsFlags := flag.NewFlagSet("resume", flag.ContinueOnError)
	runID := fsFlags.String("run-id", "", "run ID")
	reason := fsFlags.String("reason", "", "reason for resuming (required for interactive TTY resume)")
	root := fsFlags.String("root", "", "service root")
	jsonOut := fsFlags.Bool("json", false, "emit JSON")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	if *runID == "" {
		return errors.New("--run-id is required")
	}
	eng, err := loadEngineForRun(ctx, *root, *runID, false)
	if err != nil {
		return err
	}
	interactive := isInteractiveTTY(os.Stdin)
	resp, err := eng.ResumeRun(ctx, *runID, *reason, currentActorName(), interactive)
	if err != nil {
		return err
	}
	return printResponse(resp, *jsonOut)
}

func currentActorName() string {
	if u, uerr := user.Current(); uerr == nil && u.Username != "" {
		return u.Username
	}
	return "agent"
}
