package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/rtam-dev/rtam/internal/engine"
)

func cmdTelemetry(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("run telemetry", flag.ContinueOnError)
	root := fs.String("root", ".", "repo root path")
	runID := fs.String("run-id", "", "RTAM run id")
	stage := fs.String("stage", "", "workflow stage name (e.g. architect, developer, audit)")
	tokens := fs.Int64("tokens", 0, "total billed LLM tokens reported by the caller harness")
	durationMS := fs.Int64("duration-ms", 0, "optional elapsed milliseconds")
	outcome := fs.String("outcome", "", "optional stage outcome (PASS|FAIL|APPROVED)")
	human := fs.Bool("human-required", false, "mark stage as requiring human intervention")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st := strings.TrimSpace(*stage)
	if st == "" {
		return errors.New("--stage is required")
	}
	if *tokens < 0 || *durationMS < 0 {
		return errors.New("--tokens and --duration-ms must be >= 0")
	}
	rec := engine.StepRecord{
		RunID:         strings.TrimSpace(*runID),
		Stage:         st,
		DurationMS:    *durationMS,
		Tokens:        *tokens,
		HumanRequired: *human,
		Outcome:       strings.TrimSpace(*outcome),
	}
	engine.RecordStepTelemetry(ctx, *root, rec)
	if *jsonOut {
		return printJSON(map[string]any{"ok": true, "recorded": rec})
	}
	fmt.Printf("Recorded telemetry for stage=%s tokens=%d duration_ms=%d\n", rec.Stage, rec.Tokens, rec.DurationMS)
	return nil
}
