package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/rtam-dev/rtam/internal/config"
)

func cmdTune(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("run tune", flag.ContinueOnError)
	dastTimeout := fs.Int("dast-timeout", 0, "local dast.scanner_timeout_seconds (60..900)")
	startupTimeout := fs.Int("startup-timeout", 0, "local dast.startup_timeout_seconds (10..180)")
	dastMemory := fs.String("dast-memory", "", "local dast.scanner_memory (512m|1g|2g|3g|4g)")
	mutTimeout := fs.Int("mutation-timeout", 0, "local mutation.campaign_timeout_seconds (300..1500)")
	show := fs.Bool("show", false, "show current local tuning")
	reset := fs.Bool("reset", false, "remove local tuning.yaml")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	if *reset {
		path, err := config.LocalTuningPath(ctx, cwd)
		if err != nil {
			return err
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		if *jsonOut {
			return printJSON(map[string]any{"ok": true, "reset": true, "path": path})
		}
		fmt.Printf("Removed local tuning %s\n", path)
		return nil
	}
	cur, path, err := config.LoadLocalTuning(ctx, cwd)
	if err != nil {
		return err
	}
	changed := applyTuneFlags(&cur, *dastTimeout, *startupTimeout, *dastMemory, *mutTimeout)
	if !*show && changed {
		saved, err := config.SaveLocalTuning(ctx, cwd, cur)
		if err != nil {
			return err
		}
		path = saved
	}
	if *jsonOut {
		return printJSON(map[string]any{"ok": true, "path": path, "tuning": cur, "ci_ignored": true})
	}
	fmt.Printf("Local tuning (%s, ignored in --ci): %+v\n", path, cur)
	return nil
}

func applyTuneFlags(cur *config.LocalTuning, dastTimeout, startupTimeout int, dastMemory string, mutTimeout int) bool {
	changed := false
	if dastTimeout != 0 {
		cur.DASTScannerTimeoutSeconds = dastTimeout
		changed = true
	}
	if startupTimeout != 0 {
		cur.DASTStartupTimeoutSeconds = startupTimeout
		changed = true
	}
	if dastMemory != "" {
		cur.DASTScannerMemory = dastMemory
		changed = true
	}
	if mutTimeout != 0 {
		cur.MutationCampaignTimeoutSeconds = mutTimeout
		changed = true
	}
	return changed
}
