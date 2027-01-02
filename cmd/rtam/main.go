package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/rtam-dev/rtam/internal/classifier"
	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/engine"
	"github.com/rtam-dev/rtam/internal/eval"
	"github.com/rtam-dev/rtam/internal/gates"
	"github.com/rtam-dev/rtam/internal/state"
	"github.com/rtam-dev/rtam/templates"
)

var version = engine.RTAMVersion

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	ctx := context.Background()
	sub := os.Args[1]
	args := os.Args[2:]
	if err := dispatchSubcommand(ctx, sub, args); err != nil {
		fmt.Fprintf(os.Stderr, "rtam %s error: %v\n", sub, err)
		os.Exit(1)
	}
}

func dispatchSubcommand(ctx context.Context, sub string, args []string) error {
	handlers := map[string]func(context.Context, []string) error{
		"setup":     cmdSetup,
		"init":      cmdInit,
		"scan":      cmdScan,
		"review":    cmdReview,
		"verify":    cmdVerify,
		"epic":      cmdEpic,
		"upgrade":   cmdUpgrade,
		"uninstall": cmdUninstall,
		"run":       cmdRun,
	}
	if fn, ok := handlers[sub]; ok {
		return fn(ctx, args)
	}
	switch sub {
	case "version", "--version":
		fmt.Printf("rtam %s\n", version)
		return nil
	case "help", "-h", "--help":
		printUsage()
		return nil
	default:
		return fmt.Errorf("unknown subcommand %q", sub)
	}
}

func cmdRun(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printRunUsage()
		return nil
	}
	steps := map[string]func(context.Context, []string) error{
		"start":           cmdStart,
		"architect":       cmdCheckArchitect,
		"check-architect": cmdCheckArchitect,
		"answers":         cmdSaveAnswers,
		"save-answers":    cmdSaveAnswers,
		"confirm":         cmdConfirmIntent,
		"confirm-intent":  cmdConfirmIntent,
		"approve":         cmdApprove,
		"fast":            cmdVerifyFast,
		"verify-fast":     cmdVerifyFast,
		"full":            cmdVerifyFull,
		"verify-full":     cmdVerifyFull,
		"audit":           cmdCheckAudit,
		"check-audit":     cmdCheckAudit,
		"commit":          cmdVerifyCommit,
		"verify-commit":   cmdVerifyCommit,
		"evidence":        cmdEvidence,
		"clean":           cmdClean,
		"resume":          cmdResume,
		"doctor":          cmdDoctor,
		"bootstrap":       cmdBootstrap,
		"wiki":            cmdWiki,
		"retro":           cmdRetro,
		"scope-add":       cmdScopeAdd,
		"context":         cmdContext,
		"probe-compare":   cmdProbeCompare,
		"tune":            cmdTune,
		"telemetry":       cmdTelemetry,
		"capture-rule":    func(_ context.Context, a []string) error { return cmdCaptureRule(a) },
		"eval":            cmdEval,
	}
	if fn, ok := steps[args[0]]; ok {
		return fn(ctx, args[1:])
	}
	return fmt.Errorf("unknown run step %q (run `rtam run help`)", args[0])
}

func printRunUsage() {
	fmt.Fprintln(os.Stderr, `rtam run <step> [flags] — AI agent & maintenance workflow steps

  start             Initialize a feature run (Stage 0)
  architect         Validate impact-map.json (Stage 1)
  answers           Save clarification answers (Stage 1.5)
  confirm           Confirm ASD-STE100 intent echo before coding (Stage 1.5)
  approve           Approve pending deps/breaking/pipeline/config card (interactive TTY)
  resume            Resume a non-cheating ESCALATED run (auto once if config/waiver changed, or TTY)
  scope-add         Add extra files to impact-map target_files (Stage 3 surgical diff)
  context           Print compact run context digest (goal, wiki, blast radius, timings)
  probe-compare     Compare two read-only probe directories against fast-oracle metrics
  tune              View/set bounded local headroom in tuning.yaml (ignored in --ci)
  telemetry         Record optional harness-reported token usage into steps.jsonl
  fast              Run fast verification gates (Stage 3)
  full              Run full verification gates + DAST (Stage 3.8)
  audit             Validate blind spec/security verdicts (Stage 4)
  commit            Verify committed net diff and write evidence (Stage 6)
  evidence          Export run evidence (--format json|md)
  wiki              Manage repo wiki (show|add|lint)
  retro             Aggregate recent run counts, escalations, and slowest gates
  clean             Remove finished run worktrees/state
  doctor            Run environment, skill, wiki, and image parity diagnostics
  bootstrap         Install host-mode fallback scanners
  capture-rule      Scaffold incident rule + eval case
  eval              Run golden eval benchmark (--compare baseline.json)`)
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `rtam — Deterministic Governance for AI-Assisted Software
(AI generates & reviews freely; deterministic gates, state machine, and manifests enforce.)

Commands:
  rtam setup      One-time setup (stacks, container/host mode, AI skills)
  rtam init       Initialize repo config (smart app-type detection; --team for CI)
  rtam scan       Scan an entire repository (no config, no diff)
  rtam review     Review a PR or branch diff (includes anti-downgrade check)
  rtam verify     Run authoritative CI gate (rtam verify --ci)
  rtam epic       Manage single-repo & cross-repo milestone queue (start|list|plan|next|bind|check|status|complete|evidence)
  rtam upgrade    Upgrade binary (SHA-256 verified), sync skills, pull gate image
  rtam uninstall  Remove ~/.rtam/, user skills, and cached rtam-gates-{core,dast,ui} images
  rtam version    Print installed version
  rtam run <step> Run AI-agent workflow & diagnostic steps (see: rtam run help)`)
}

func cmdInit(ctx context.Context, args []string) error {
	fsFlags := flag.NewFlagSet("init", flag.ContinueOnError)
	team := fsFlags.Bool("team", false, "write rtam.yaml inside the repository (committed to Git for team/CI mode) instead of personal ~/.rtam/projects/<project_id>/config/rtam.yaml")
	svcType := fsFlags.String("type", "auto", "service profile override: auto|http-api|grpc-api|cli|worker|library")
	pinImage := fsFlags.Bool("pin-image", false, "pin gate_images.{core,dast,ui} to locally cached @sha256 digests (for strict --ci reproducibility)")
	force := fsFlags.Bool("force", false, "update service.type/exposed_surfaces in place on an existing config while preserving custom fields")
	reset := fsFlags.Bool("reset", false, "overwrite an existing rtam config completely from the blank starter template")
	asJSON := fsFlags.Bool("json", false, "emit structured JSON output (including NEEDS_SERVICE_PROFILE guidance)")
	root := fsFlags.String("root", ".", "target service directory")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	if fsFlags.NArg() > 0 {
		arg := fsFlags.Arg(0)
		return fmt.Errorf("unexpected argument %q (did you mean --%s?)", arg, arg)
	}

	absRoot, err := filepath.Abs(*root)
	if err != nil {
		return err
	}
	stack := detectStack(absRoot)
	profile, err := resolveInitProfile(absRoot, stack, *svcType)
	if err != nil {
		return err
	}
	cfgPath, perm, err := resolveInitConfigPath(absRoot, *team)
	if err != nil {
		return err
	}
	var gateImages config.GateImagesConfig
	if *pinImage {
		gateImages = engine.ResolveDefaultGateImages(ctx)
	}
	spec := initConfigSpec{
		CfgPath: cfgPath, ServiceDir: absRoot, Stack: stack, Profile: profile,
		GateImages: gateImages, Perm: perm, Team: *team, Force: *force, Reset: *reset, JSONOut: *asJSON,
	}
	return writeInitConfig(spec)
}

func resolveInitProfile(absRoot, stack, svcType string) (config.ServiceProfile, error) {
	ov := strings.TrimSpace(svcType)
	if ov == "" || strings.EqualFold(ov, "auto") {
		return config.DetectServiceProfile(absRoot, stack), nil
	}
	p, ok := config.OverrideServiceProfile(ov)
	if !ok {
		return config.ServiceProfile{}, fmt.Errorf("invalid --type %q (use auto|http-api|grpc-api|cli|worker|library)", ov)
	}
	return p, nil
}

func resolveInitConfigPath(absRoot string, team bool) (string, os.FileMode, error) {
	cfgPath := filepath.Join(absRoot, "rtam.yaml")
	if team {
		return cfgPath, 0o644, nil
	}
	personalPath, err := config.PersonalConfigPath(absRoot)
	if err != nil {
		return "", 0, err
	}
	if _, serr := os.Stat(cfgPath); serr == nil {
		fmt.Fprintf(os.Stderr, "note: repository team config already exists at %s (repo rtam.yaml always takes priority over personal config)\n", cfgPath)
	}
	return personalPath, state.FilePerm, nil
}

type initConfigSpec struct {
	CfgPath    string
	ServiceDir string
	Stack      string
	Profile    config.ServiceProfile
	GateImages config.GateImagesConfig
	Perm       os.FileMode
	Team       bool
	Force      bool
	Reset      bool
	JSONOut    bool
}

type initJSONOutput struct {
	Status            string                 `json:"status"`
	ConfigPath        string                 `json:"config_path"`
	Stack             string                 `json:"stack"`
	ServiceType       string                 `json:"service_type"`
	ExposedSurfaces   []string               `json:"exposed_surfaces"`
	Reason            string                 `json:"reason"`
	NeedsConfirmation bool                   `json:"needs_confirmation"`
	InspectedMarkers  []string               `json:"inspected_markers,omitempty"`
	ProfileImpacts    []config.ProfileImpact `json:"profile_impacts,omitempty"`
	NextCommand       string                 `json:"next_command,omitempty"`
	Changes           []string               `json:"changes,omitempty"`
}

func emitInitResult(spec initConfigSpec, status string, changes []string) error {
	if !spec.JSONOut {
		return nil
	}
	out := initJSONOutput{
		Status:            status,
		ConfigPath:        spec.CfgPath,
		Stack:             spec.Stack,
		ServiceType:       spec.Profile.Type,
		ExposedSurfaces:   spec.Profile.ExposedSurfaces,
		Reason:            spec.Profile.Reason,
		NeedsConfirmation: spec.Profile.NeedsConfirmation,
		Changes:           changes,
	}
	if spec.Profile.NeedsConfirmation {
		out.Status = "NEEDS_SERVICE_PROFILE"
		out.InspectedMarkers, out.ProfileImpacts = config.ServiceProfileGuidance(spec.Stack)
		out.NextCommand = "rtam init --type <http-api|grpc-api|cli|worker|library> --force"
		if spec.Team {
			out.NextCommand += " --team"
		}
	}
	return printJSON(out)
}

func writeInitConfig(spec initConfigSpec) error {
	detectedExcluded := config.DetectExcludedBuildDirs(spec.ServiceDir, spec.Stack)
	if _, err := os.Stat(spec.CfgPath); !os.IsNotExist(err) && !spec.Reset {
		return syncExistingInitConfig(spec, detectedExcluded)
	}
	if err := os.MkdirAll(filepath.Dir(spec.CfgPath), state.DirPerm); err != nil {
		return err
	}
	raw, err := templates.FS.ReadFile("rtam-" + spec.Stack + ".yaml")
	if err != nil {
		return err
	}
	raw = config.ApplyServiceProfileToTemplate(raw, spec.Profile)
	raw = config.ApplyGateImagesToTemplate(raw, spec.GateImages)
	merged, _, merr := config.MergeExistingConfigYAML(raw, detectedExcluded)
	if merr != nil {
		return fmt.Errorf("merge init config template: %w", merr)
	}
	raw = merged
	if uiCfg, hasUI := config.DetectUIGovernance(spec.ServiceDir); hasUI {
		withUI, _, uerr := mergeUIGovernanceYAML(raw, uiCfg)
		if uerr != nil {
			return fmt.Errorf("merge UI governance template: %w", uerr)
		}
		raw = withUI
	}
	if withExtras, _, eerr := config.MergeSmartExtrasYAML(raw, config.DetectSmartExtras(spec.ServiceDir, spec.Stack)); eerr != nil {
		return fmt.Errorf("merge smart auto-detected config: %w", eerr)
	} else {
		raw = withExtras
	}
	if err := os.WriteFile(spec.CfgPath, raw, spec.Perm); err != nil {
		return err
	}
	maybeScaffoldDesignSystem(spec)
	modeLabel := "personal zero-footprint"
	if spec.Team {
		modeLabel = "team"
	}
	gateLabel := spec.GateImages.Core
	if gateLabel == "" {
		gateLabel = "ghcr.io/vrajeshshah/rtam-gates-{core,dast,ui}:" + engine.RTAMVersion + " (auto-tracks rtam version)"
	}
	fmt.Fprintf(os.Stderr, "created %s config %s (stack=%s, type=%s, exposed_surfaces=%v, gate_images=%s; reason: %s)\n",
		modeLabel, spec.CfgPath, spec.Stack, spec.Profile.Type, spec.Profile.ExposedSurfaces, gateLabel, spec.Profile.Reason)
	if spec.Profile.NeedsConfirmation && !spec.JSONOut {
		markers, impacts := config.ServiceProfileGuidance(spec.Stack)
		fmt.Fprintf(os.Stderr, "ACTION_REQUIRED (NEEDS_SERVICE_PROFILE): no definitive framework/CLI markers detected; defaulted to %s (exposed_surfaces=%v).\n", spec.Profile.Type, spec.Profile.ExposedSurfaces)
		fmt.Fprintf(os.Stderr, "Inspected: %s\n", strings.Join(markers, "; "))
		for _, imp := range impacts {
			fmt.Fprintf(os.Stderr, "  - %-8s surfaces=%v dast=%s contracts=%s\n", imp.Type, imp.ExposedSurfaces, imp.DAST, imp.Contracts)
		}
		fmt.Fprintf(os.Stderr, "Inspect the repo or ask the user, then re-run: rtam init --type <http-api|grpc-api|cli|worker|library> --force\n")
	}
	return emitInitResult(spec, "OK", nil)
}

func maybeScaffoldDesignSystem(spec initConfigSpec) {
	caps := gates.DetectRepoCapabilities(spec.ServiceDir, ".", nil)
	if !caps.HasUI {
		return
	}
	targetDir := spec.ServiceDir
	if !spec.Team {
		targetDir = filepath.Dir(spec.CfgPath)
	}
	dsPath := filepath.Join(targetDir, "design-system.md")
	if _, err := os.Stat(dsPath); err == nil {
		return
	}
	dsBytes, err := templates.FS.ReadFile("design-system.md")
	if err != nil {
		return
	}
	if err := os.WriteFile(dsPath, dsBytes, spec.Perm); err == nil {
		fmt.Fprintf(os.Stderr, "scaffolded UI design system contract %s\n", dsPath)
	}
}

func syncExistingInitConfig(spec initConfigSpec, detectedExcluded []string) error {
	existingRaw, err := os.ReadFile(spec.CfgPath)
	if err != nil {
		return err
	}
	updated, changes, err := config.MergeExistingConfigYAML(existingRaw, detectedExcluded)
	if err != nil {
		return err
	}
	if uiCfg, hasUI := config.DetectUIGovernance(spec.ServiceDir); hasUI {
		if withUI, uChanged, uerr := mergeUIGovernanceYAML(updated, uiCfg); uerr == nil && uChanged {
			updated = withUI
			changes = append(changes, "added ui consistency defaults (tokens/primitives/viewports)")
		}
	}
	if withExtras, eChanges, eerr := config.MergeSmartExtrasYAML(updated, config.DetectSmartExtras(spec.ServiceDir, spec.Stack)); eerr == nil && len(eChanges) > 0 {
		updated = withExtras
		changes = append(changes, eChanges...)
	}
	if spec.Force {
		var pChanged bool
		updated, pChanged, err = config.UpdateServiceProfileInYAML(updated, spec.Profile)
		if err != nil {
			return err
		}
		if pChanged {
			changes = append(changes, fmt.Sprintf("updated service.type=%s exposed_surfaces=%v (custom sections preserved)", spec.Profile.Type, spec.Profile.ExposedSurfaces))
		}
	}
	modeLabel := "personal"
	if spec.Team {
		modeLabel = "team"
	}
	if len(changes) == 0 {
		fmt.Fprintf(os.Stderr, "%s config %s is already up to date (custom fields preserved; pass --reset to rewrite from blank template)\n", modeLabel, spec.CfgPath)
		return emitInitResult(spec, "OK", nil)
	}
	if err := os.WriteFile(spec.CfgPath, updated, spec.Perm); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "updated %s config %s:\n", modeLabel, spec.CfgPath)
	for _, ch := range changes {
		fmt.Fprintf(os.Stderr, "  - %s\n", ch)
	}
	return emitInitResult(spec, "OK", changes)
}

func mergeUIGovernanceYAML(raw []byte, ui config.UIConfig) ([]byte, bool, error) {
	return config.MergeUIGovernanceYAML(raw, ui)
}

func cmdStart(ctx context.Context, args []string) error {
	fsFlags := flag.NewFlagSet("start", flag.ContinueOnError)
	slug := fsFlags.String("slug", "", "short kebab-case slug")
	tier := fsFlags.Int("tier", -1, "minimum requested tier (0|1|2)")
	keywords := fsFlags.String("keywords", "", "comma-separated keywords")
	var allowPaths multiStringFlag
	fsFlags.Var(&allowPaths, "allow-path", "extra allowed repo-relative glob")
	allowPolicy := fsFlags.Bool("allow-policy-change", false, "allow policy file changes")
	allowDirty := fsFlags.Bool("allow-dirty-baseline", false, "allow pre-existing dirty files inside allowed_paths")
	allowBaseFail := fsFlags.Bool("allow-baseline-failures", false, "allow Stage 0 baseline measurement when pre-existing unit tests fail")
	preApproved := fsFlags.Bool("pre-approved", false, "mark intent echo pre-approved (for structured/autonomous tickets)")
	baselineTests := fsFlags.Int("baseline-tests", 0, "baseline unit test count override")
	root := fsFlags.String("root", "", "service directory containing rtam.yaml")
	jsonOut := fsFlags.Bool("json", false, "emit JSON output")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}

	eng, err := loadEngine(ctx, *root, false)
	if err != nil {
		return err
	}

	var kwList []string
	for _, k := range strings.Split(*keywords, ",") {
		if t := strings.TrimSpace(k); t != "" {
			kwList = append(kwList, t)
		}
	}

	opts := engine.StartOptions{
		Slug:                  *slug,
		HasRequestedTier:      *tier >= 0,
		RequestedTier:         *tier,
		Keywords:              kwList,
		AllowPaths:            allowPaths,
		AllowPolicyChange:     *allowPolicy,
		AllowDirtyBaseline:    *allowDirty,
		AllowBaselineFailures: *allowBaseFail,
		PreApproved:           *preApproved,
		BaselineUnitTests:     *baselineTests,
	}
	resp, err := eng.Start(ctx, opts)
	if err != nil {
		return err
	}
	return printResponse(resp, *jsonOut)
}

func cmdCheckArchitect(ctx context.Context, args []string) error {
	runID, root, jsonOut, err := parseRunArgs("check-architect", args)
	if err != nil {
		return err
	}
	eng, err := loadEngineForRun(ctx, root, runID, false)
	if err != nil {
		return err
	}
	resp, err := eng.CheckArchitect(ctx, runID)
	if err != nil {
		return err
	}
	return printResponse(resp, jsonOut)
}

func cmdConfirmIntent(ctx context.Context, args []string) error {
	fsFlags := flag.NewFlagSet("confirm", flag.ContinueOnError)
	runID := fsFlags.String("run-id", "", "run ID")
	note := fsFlags.String("note", "", "optional confirmation note")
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
	if store, serr := state.OpenExistingRunStore(eng.Git.RepoRoot, *runID); serr == nil {
		if st, _, lerr := store.LoadOrRecover(); lerr == nil && st.IntentConfirmedBy != "pre_approved" && !isInteractiveTTY(os.Stdin) {
			return errors.New("NON_INTERACTIVE_TTY: interactive `rtam run confirm` requires a terminal (use --pre-approved on `rtam run start` for autonomous runs)")
		}
	}
	resp, err := eng.ConfirmIntent(ctx, *runID, *note)
	if err != nil {
		return err
	}
	return printResponse(resp, *jsonOut)
}

func cmdSaveAnswers(ctx context.Context, args []string) error {
	fsFlags := flag.NewFlagSet("save-answers", flag.ContinueOnError)
	runID := fsFlags.String("run-id", "", "run ID")
	file := fsFlags.String("file", "", "path to answers.json")
	root := fsFlags.String("root", "", "service root")
	jsonOut := fsFlags.Bool("json", false, "emit JSON")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	if *runID == "" || *file == "" {
		return errors.New("--run-id and --file are required")
	}
	eng, err := loadEngineForRun(ctx, *root, *runID, false)
	if err != nil {
		return err
	}
	resp, err := eng.SaveAnswers(ctx, *runID, *file)
	if err != nil {
		return err
	}
	return printResponse(resp, *jsonOut)
}

func parseRunArgsWithLanes(name string, args []string) (runID, root string, jsonOut bool, skipLanes, requireLanes []string, reason string, err error) {
	fsFlags := flag.NewFlagSet(name, flag.ContinueOnError)
	rid := fsFlags.String("run-id", "", "run ID")
	rt := fsFlags.String("root", "", "service root")
	jo := fsFlags.Bool("json", false, "emit JSON")
	skip := fsFlags.String("skip-lane", "", "comma-separated local lanes to skip (ignored in --ci)")
	req := fsFlags.String("require-lane", "", "comma-separated lanes to escalate (e.g. perf,security_audit)")
	rsn := fsFlags.String("reason", "", "audit reason required with --skip-lane")
	if err := fsFlags.Parse(args); err != nil {
		return "", "", false, nil, nil, "", err
	}
	if *rid == "" {
		return "", "", false, nil, nil, "", errors.New("--run-id is required")
	}
	return *rid, *rt, *jo, splitCSV(*skip), splitCSV(*req), *rsn, nil
}

func cmdVerifyFast(ctx context.Context, args []string) error {
	runID, root, jsonOut, skipLanes, requireLanes, reason, err := parseRunArgsWithLanes("verify-fast", args)
	if err != nil {
		return err
	}
	eng, err := loadEngineForRun(ctx, root, runID, false)
	if err != nil {
		return err
	}
	if len(skipLanes) > 0 {
		ctx = engine.WithLaneOverrides(ctx, skipLanes, reason)
	}
	if len(requireLanes) > 0 {
		ctx = engine.WithRequireLanes(ctx, requireLanes)
	}
	resp, err := eng.VerifyFast(ctx, runID)
	if err != nil {
		return err
	}
	if err := printResponse(resp, jsonOut); err != nil {
		return err
	}
	if !resp.OK {
		os.Exit(1)
	}
	return nil
}

func cmdVerifyFull(ctx context.Context, args []string) error {
	fsFlags := flag.NewFlagSet("verify-full", flag.ContinueOnError)
	runID := fsFlags.String("run-id", "", "run ID")
	tier := fsFlags.Int("tier", -1, "minimum tier floor")
	skipPerf := fsFlags.Bool("skip-perf", false, "skip optional performance checks (bundle budget and smoke load) for this local run")
	skipLane := fsFlags.String("skip-lane", "", "comma-separated local lanes to skip (ignored in --ci)")
	requireLane := fsFlags.String("require-lane", "", "comma-separated lanes to escalate (e.g. perf,security_audit)")
	skipReason := fsFlags.String("reason", "", "audit reason required with --skip-lane")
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
	if *skipPerf {
		ctx = gates.WithSkipPerf(ctx)
	}
	if lanes := splitCSV(*skipLane); len(lanes) > 0 {
		ctx = engine.WithLaneOverrides(ctx, lanes, *skipReason)
	}
	if lanes := splitCSV(*requireLane); len(lanes) > 0 {
		ctx = engine.WithRequireLanes(ctx, lanes)
	}
	ctx = gates.WithProgressWriter(ctx, os.Stderr)
	var tierPtr *int
	if *tier >= 0 {
		tierPtr = tier
	}
	resp, err := eng.VerifyFull(ctx, *runID, tierPtr)
	if err != nil {
		return err
	}
	if err := printResponse(resp, *jsonOut); err != nil {
		return err
	}
	if !resp.OK {
		os.Exit(1)
	}
	return nil
}

func cmdCheckAudit(ctx context.Context, args []string) error {
	runID, root, jsonOut, skipLanes, requireLanes, reason, err := parseRunArgsWithLanes("check-audit", args)
	if err != nil {
		return err
	}
	eng, err := loadEngineForRun(ctx, root, runID, false)
	if err != nil {
		return err
	}
	if len(skipLanes) > 0 {
		ctx = engine.WithLaneOverrides(ctx, skipLanes, reason)
	}
	if len(requireLanes) > 0 {
		ctx = engine.WithRequireLanes(ctx, requireLanes)
	}
	resp, err := eng.CheckAudit(ctx, runID)
	if err != nil {
		return err
	}
	if err := printResponse(resp, jsonOut); err != nil {
		return err
	}
	if !resp.OK {
		os.Exit(1)
	}
	return nil
}

func cmdVerifyCommit(ctx context.Context, args []string) error {
	fsFlags := flag.NewFlagSet("verify-commit", flag.ContinueOnError)
	runID := fsFlags.String("run-id", "", "run ID")
	commitRef := fsFlags.String("commit", "HEAD", "commit SHA or ref")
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
	resp, err := eng.VerifyCommit(ctx, *runID, *commitRef)
	if err != nil {
		return err
	}
	if err := printResponse(resp, *jsonOut); err != nil {
		return err
	}
	if !resp.OK {
		os.Exit(1)
	}
	return nil
}

func cmdEvidence(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "export" {
		return errors.New("usage: rtam run evidence export --run-id <id> --output <path> [--format json|md]")
	}
	fsFlags := flag.NewFlagSet("evidence export", flag.ContinueOnError)
	runID := fsFlags.String("run-id", "", "run ID")
	output := fsFlags.String("output", "", "output file path")
	format := fsFlags.String("format", "json", "json|md")
	root := fsFlags.String("root", "", "service root")
	if err := fsFlags.Parse(args[1:]); err != nil {
		return err
	}
	if *runID == "" || *output == "" {
		return errors.New("--run-id and --output are required")
	}
	if *format != "json" && *format != "md" {
		return fmt.Errorf("invalid --format %q (want json or md)", *format)
	}
	eng, err := loadEngineForRun(ctx, *root, *runID, false)
	if err != nil {
		return err
	}
	store, err := state.OpenExistingRunStore(eng.Git.RepoRoot, *runID)
	if err != nil {
		return err
	}
	srcName := "evidence.json"
	if *format == "md" {
		srcName = "pr-evidence.md"
	}
	data, err := store.ReadRunFile(srcName)
	if err != nil {
		return fmt.Errorf("read %s (run `rtam run commit` first): %w", srcName, err)
	}
	if err := os.MkdirAll(filepath.Dir(*output), 0o755); err != nil {
		return err
	}
	return os.WriteFile(*output, data, 0o644)
}

func cmdVerify(ctx context.Context, args []string) error {
	opts, err := parseVerifyArgs(args)
	if err != nil {
		return err
	}
	eng, err := loadEngine(ctx, opts.Root, opts.CIMode)
	if err != nil {
		return err
	}
	baseSHA, err := resolveCIBaseSHA(ctx, eng.Git, opts.BaseFlag)
	if err != nil {
		return err
	}
	headSHA, err := eng.Git.RevParse(ctx, "HEAD")
	if err != nil {
		return err
	}
	cfg, err := resolveVerifyConfig(ctx, eng, baseSHA, opts)
	if err != nil {
		return err
	}
	allowedGlobs := config.ResolveAllowedRepoGlobs(eng.Loaded.ServiceRelDir, cfg.AllowedPaths, nil)
	vctx := &verifyExecCtx{
		Eng: eng, BaseSHA: baseSHA, HeadSHA: headSHA,
		AllowedGlobs: allowedGlobs, Config: &cfg, Opts: opts,
	}
	if err := runVerifyPrelims(ctx, vctx); err != nil {
		return err
	}
	gateResults, err := executeVerifyGatePipeline(ctx, vctx)
	if err != nil {
		return err
	}
	return outputVerifyEvidence(vctx, gateResults)
}

type verifyExecCtx struct {
	Eng          *engine.Engine
	BaseSHA      string
	HeadSHA      string
	AllowedGlobs []string
	Config       *config.RepoConfig
	Opts         verifyCLIOpts
	Net          *state.ManifestResult
	BGInfo       *engine.BreakGlassInfo
	EffTier      int
}

type verifyCLIOpts struct {
	FastOnly      bool
	CIMode        bool
	BaseFlag      string
	BaselineTests int
	TierFlag      int
	AllowPolicy   bool
	Root          string
	JSONOut       bool
}

func parseVerifyArgs(args []string) (verifyCLIOpts, error) {
	fsFlags := flag.NewFlagSet("verify", flag.ContinueOnError)
	fastOnly := fsFlags.Bool("fast", false, "run fast gates only")
	fullFlag := fsFlags.Bool("full", false, "run full gates")
	ciMode := fsFlags.Bool("ci", false, "authoritative CI mode")
	baseFlag := fsFlags.String("base", "", "base commit SHA")
	baselineTests := fsFlags.Int("baseline-tests", 0, "baseline unit test count")
	tierFlag := fsFlags.Int("tier", -1, "minimum requested tier")
	allowPolicy := fsFlags.Bool("allow-policy-change", false, "allow policy change with CODEOWNERS approval")
	root := fsFlags.String("root", "", "service root")
	jsonOut := fsFlags.Bool("json", false, "emit JSON")
	if err := fsFlags.Parse(args); err != nil {
		return verifyCLIOpts{}, err
	}
	_ = *fullFlag
	return verifyCLIOpts{
		FastOnly: *fastOnly, CIMode: *ciMode, BaseFlag: *baseFlag,
		BaselineTests: *baselineTests, TierFlag: *tierFlag, AllowPolicy: *allowPolicy,
		Root: *root, JSONOut: *jsonOut,
	}, nil
}

func resolveVerifyConfig(ctx context.Context, eng *engine.Engine, baseSHA string, opts verifyCLIOpts) (config.RepoConfig, error) {
	if opts.CIMode {
		repoPrefix := filepath.Clean(eng.Git.RepoRoot) + string(filepath.Separator)
		if !strings.HasPrefix(filepath.Clean(eng.Loaded.ConfigPath), repoPrefix) {
			return config.RepoConfig{}, errors.New("CI mode requires a repository-committed rtam.yaml (run `rtam init --team` and commit rtam.yaml)")
		}
	}
	cfg := eng.Loaded.Config
	if opts.CIMode && !opts.AllowPolicy {
		cfgRel := "rtam.yaml"
		if eng.Loaded.ServiceRelDir != "." && eng.Loaded.ServiceRelDir != "" {
			cfgRel = eng.Loaded.ServiceRelDir + "/rtam.yaml"
		}
		baseCfgRaw, showErr := eng.Git.ShowFile(ctx, baseSHA, cfgRel)
		if showErr == nil {
			parsed, perr := config.ParseAndValidate(baseCfgRaw)
			if perr != nil {
				return config.RepoConfig{}, fmt.Errorf("BASE_CONFIG_INVALID (%s at %s): %w", cfgRel, baseSHA, perr)
			}
			cfg = *parsed
		}
	}
	return cfg, nil
}

func runVerifyPrelims(ctx context.Context, vctx *verifyExecCtx) error {
	net, err := state.BuildCommittedNetManifest(ctx, state.ManifestReq{
		Git: vctx.Eng.Git, ServiceRelDir: vctx.Eng.Loaded.ServiceRelDir, BaseSHA: vctx.BaseSHA,
		CommitSHA: vctx.HeadSHA, AllowedRepoGlobs: vctx.AllowedGlobs, ProtectedPaths: vctx.Config.ProtectedPaths,
	})
	if err != nil {
		return err
	}
	if err := gates.CheckPolicyTamper(ctx, vctx.Eng.Git, vctx.Eng.Loaded.ServiceRelDir, "", net.Entries, vctx.Opts.AllowPolicy); err != nil {
		return err
	}
	if err := gates.CheckSuppressionTokens(ctx, vctx.Eng.Git, vctx.BaseSHA, net.Entries, vctx.Config.AntiCheat.ExtraSuppressionPatterns); err != nil {
		return err
	}
	bgInfo, err := engine.ParseBreakGlassTrailers(ctx, vctx.Eng.Git.RepoRoot, vctx.BaseSHA, vctx.HeadSHA)
	if err != nil {
		return err
	}
	if bgInfo.Active {
		if vctx.Opts.CIMode && os.Getenv("RTAM_BREAK_GLASS_APPROVED") != "true" {
			return errors.New("BREAK_GLASS_UNAPPROVED: Rtam-Break-Glass in CI requires RTAM_BREAK_GLASS_APPROVED=true (CODEOWNER/on-call approval)")
		}
		if err := engine.NotifyBreakGlassWebhook(ctx, os.Getenv("RTAM_BREAK_GLASS_WEBHOOK"), vctx.HeadSHA, bgInfo); err != nil {
			fmt.Fprintf(os.Stderr, "warning: break-glass webhook notification failed: %v\n", err)
		}
	}
	detectedTier, err := classifier.ClassifyDiff(ctx, vctx.Eng.Git, vctx.BaseSHA, vctx.Eng.Loaded.ServiceRelDir, net.Entries, vctx.Config)
	if err != nil {
		return err
	}
	reqTier := 0
	if vctx.Opts.TierFlag >= 0 {
		reqTier = vctx.Opts.TierFlag
	}
	vctx.Net = net
	vctx.BGInfo = bgInfo
	vctx.EffTier = classifier.EffectiveTier(detectedTier, 0, reqTier, 0)
	return nil
}

func executeVerifyGatePipeline(ctx context.Context, vctx *verifyExecCtx) (map[string]string, error) {
	rec := gates.NewTimingRecorder()
	ctx = gates.WithTimingRecorder(ctx, rec)
	defer func() {
		if snap := rec.Snapshot(); len(snap) > 0 {
			parts := make([]string, 0, len(snap))
			for _, k := range gates.SortedTimingKeys(snap) {
				parts = append(parts, fmt.Sprintf("%s=%dms", k, snap[k]))
			}
			fmt.Fprintf(os.Stderr, "  timings: %s\n", strings.Join(parts, ", "))
		}
	}()
	gateResults := map[string]string{"anti_cheat": "PASS"}
	tmpVerifyDir, err := state.MkdirTemp("rtam-verify-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmpVerifyDir) }()
	reportsDir := filepath.Join(tmpVerifyDir, "reports")
	if err := os.MkdirAll(reportsDir, state.DirPerm); err != nil {
		return nil, err
	}
	entries := vctx.Net.Entries
	if len(entries) > 0 {
		if err := gates.RunScopedGitleaks(ctx, vctx.Eng.Git.RepoRoot, filepath.Join(tmpVerifyDir, "tmp-gitleaks"), vctx.Config.CoreImage(), vctx.Opts.CIMode, entries); err != nil {
			return nil, err
		}
		gateResults["gitleaks"] = "PASS"
	} else {
		gateResults["gitleaks"] = "SKIPPED"
	}

	trustedLoaded := vctx.Eng.Loaded
	trustedLoaded.Config = *vctx.Config
	hooks := buildLiveGateHooks(liveHooksOptions{
		Git: vctx.Eng.Git, Loaded: trustedLoaded, BaseSHA: vctx.BaseSHA,
		AllowedGlobs: vctx.AllowedGlobs, UseStatic: true, StaticEntries: entries, CIMode: vctx.Opts.CIMode,
	})
	executedTests, err := hooks.RunFastStackGates(ctx, vctx.Eng.Loaded.ServiceDir, reportsDir, vctx.Config)
	if err != nil {
		return nil, err
	}
	gateResults["verify_fast"] = "PASS"
	if vctx.Opts.BaselineTests > 0 {
		if executedTests < vctx.Opts.BaselineTests {
			return nil, fmt.Errorf("TEST_COUNT_FLOOR_VIOLATED: executed %d < baseline %d", executedTests, vctx.Opts.BaselineTests)
		}
		gateResults["test_count_floor"] = "PASS"
	} else {
		gateResults["test_count_floor"] = "UNVERIFIED"
	}
	if vctx.Opts.FastOnly {
		gateResults["verify_full"] = "SKIPPED"
		return gateResults, nil
	}
	fullRes, err := hooks.RunFullStackGates(ctx, vctx.Eng.Loaded.ServiceDir, reportsDir, vctx.EffTier, vctx.Config)
	if err != nil {
		return nil, err
	}
	for k, v := range fullRes {
		gateResults[k] = v
	}
	gateResults["verify_full"] = "PASS"
	return gateResults, nil
}

func outputVerifyEvidence(vctx *verifyExecCtx, gateResults map[string]string) error {
	authority := "LOCAL_INFORMATIVE"
	if vctx.Opts.CIMode {
		authority = "CI_AUTHORITATIVE"
	}
	st := &state.RunState{
		RunID: "verify-" + shortPrefix(vctx.HeadSHA, 8), BaseSHA: vctx.BaseSHA,
		GreenManifest: vctx.Net.CanonicalHash, Tier: vctx.EffTier,
		VerifiedFiles: vctx.Net.VerifiedFiles, GateResults: gateResults,
	}
	evDoc, err := engine.BuildEvidence(engine.EvidenceInput{
		State: st, Authority: authority, CommitSHA: vctx.HeadSHA, RTAMVersion: version,
		GateImageDigest: vctx.Config.CoreImage(), BreakGlass: vctx.BGInfo.Active,
		BGIncident: vctx.BGInfo.IncidentID, BGReason: vctx.BGInfo.Reason,
	})
	if err != nil {
		return err
	}
	if vctx.Opts.JSONOut {
		return printJSON(evDoc)
	}
	fmt.Printf("VERIFIED (%s) | commit=%s | tier=%d | manifest=%s\n", authority, shortPrefix(vctx.HeadSHA, 8), vctx.EffTier, shortPrefix(vctx.Net.CanonicalHash, 12))
	return nil
}

func cmdClean(ctx context.Context, args []string) error {
	fsFlags := flag.NewFlagSet("clean", flag.ContinueOnError)
	runID := fsFlags.String("run-id", "", "specific run ID to remove")
	all := fsFlags.Bool("all", false, "remove all runs for this repository")
	root := fsFlags.String("root", "", "service root")
	jsonOut := fsFlags.Bool("json", false, "emit JSON")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	if *runID == "" && !*all {
		return errors.New("pass --run-id <id> or --all")
	}
	startDir := *root
	if startDir == "" {
		var werr error
		startDir, werr = os.Getwd()
		if werr != nil {
			return werr
		}
	}
	gitClient, err := state.NewGitClient(ctx, startDir)
	if err != nil {
		return err
	}
	removed, err := cleanRuns(gitClient.RepoRoot, *runID)
	if err != nil {
		return err
	}
	if jsonOut != nil && *jsonOut {
		return printJSON(map[string]any{"ok": true, "removed": removed})
	}
	fmt.Printf("cleaned %d run(s)\n", len(removed))
	return nil
}

func cleanRuns(repoRoot, runID string) ([]string, error) {
	if runID != "" {
		if err := removeLockedRunDir(repoRoot, runID); err != nil {
			return nil, err
		}
		return []string{runID}, nil
	}
	_, projDir, err := config.ProjectDir(context.Background(), repoRoot)
	if err != nil {
		return nil, err
	}
	repoRunsDir := filepath.Join(projDir, "runs")
	entries, err := os.ReadDir(repoRunsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var removed []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if err := removeLockedRunDir(repoRoot, e.Name()); err != nil {
			return nil, err
		}
		removed = append(removed, e.Name())
	}
	return removed, nil
}

func removeLockedRunDir(repoRoot, runID string) error {
	store, err := state.OpenExistingRunStore(repoRoot, runID)
	if err != nil {
		return err
	}
	unlock, err := store.Lock(true)
	if err != nil {
		return fmt.Errorf("run %s is active: %w", runID, err)
	}
	unlock()
	return os.RemoveAll(store.RunDir)
}

func cmdDoctor(ctx context.Context, args []string) error {
	fsFlags := flag.NewFlagSet("doctor", flag.ContinueOnError)
	root := fsFlags.String("root", "", "service root")
	jsonOut := fsFlags.Bool("json", false, "emit JSON")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	var cfg *config.RepoConfig
	var repoRoot string
	if eng, err := loadEngine(ctx, *root, false); err == nil {
		cfg = &eng.Loaded.Config
		repoRoot = eng.Git.RepoRoot
	}
	rep := engine.RunDoctorForRepo(ctx, cfg, repoRoot)
	if *jsonOut {
		if err := printJSON(rep); err != nil {
			return err
		}
	} else {
		for _, c := range rep.Checks {
			fmt.Printf("[%s] [%s] %s: %s\n", c.Status, c.TrustBoundary, c.Name, c.Detail)
		}
	}
	if !rep.OK {
		return errors.New("DOCTOR_FAILED: one or more pre-flight checks failed")
	}
	return nil
}

func cmdBootstrap(ctx context.Context, args []string) error {
	fsFlags := flag.NewFlagSet("bootstrap", flag.ContinueOnError)
	manifestFlag := fsFlags.String("manifest", "", "optional JSON manifest of {name, url, sha256}")
	jsonOut := fsFlags.Bool("json", false, "emit JSON")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	var tools []engine.BootstrapTool
	if *manifestFlag != "" {
		raw, err := os.ReadFile(*manifestFlag)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &tools); err != nil {
			return err
		}
	} else {
		tools = engine.DefaultBootstrapManifest()
	}
	var installed []string
	for _, tl := range tools {
		if tl.SHA256 == "" {
			return fmt.Errorf("bootstrap requires pinned SHA-256 checksums (pass --manifest <path> with sha256)")
		}
		p, err := engine.InstallVerifiedTool(ctx, tl)
		if err != nil {
			return err
		}
		installed = append(installed, p)
	}
	if *jsonOut {
		return printJSON(map[string]any{"ok": true, "installed": installed})
	}
	for _, p := range installed {
		fmt.Printf("installed %s\n", p)
	}
	return nil
}

func cmdCaptureRule(args []string) error {
	fsFlags := flag.NewFlagSet("capture-rule", flag.ContinueOnError)
	id := fsFlags.String("id", "", "rule slug")
	name := fsFlags.String("name", "", "alias for --id")
	ruleType := fsFlags.String("type", "opengrep", "opengrep|rego")
	incident := fsFlags.String("incident", "", "optional incident/PR ID")
	platformRoot := fsFlags.String("platform-root", ".", "path inside rtam platform repository")
	jsonOut := fsFlags.Bool("json", false, "emit JSON")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	slug := *id
	if slug == "" {
		slug = *name
	}
	if slug == "" {
		return errors.New("--id (or --name) is required")
	}
	res, err := engine.CaptureRule(*platformRoot, slug, *ruleType, *incident)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(res)
	}
	fmt.Printf("captured rule: %s\neval fixture: %s\n", res.RulePath, res.EvalCaseDir)
	return nil
}

func cmdSetup(ctx context.Context, args []string) error {
	fsFlags := flag.NewFlagSet("setup", flag.ContinueOnError)
	stackFlag := fsFlags.String("stack", "", "go|python|dotnet|java|typescript|all (or comma-separated; aliases: ts,js,node,bun,csharp)")
	modeFlag := fsFlags.String("mode", "", "container|host")
	skillTarget := fsFlags.String("skill-target", "auto", "auto|claude|antigravity|copilot|codex|all")
	skipSkill := fsFlags.Bool("skip-skill", false, "skip installing universal user-level AI skill")
	autoYes := fsFlags.Bool("yes", false, "execute install commands after showing plan without prompting")
	jsonOut := fsFlags.Bool("json", false, "emit JSON setup plan")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}

	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	platformRoot := ""
	if pr, perr := findPlatformRootOptional(cwd); perr == nil {
		platformRoot = pr
	}
	stacks, modeInput, err := resolveSetupInputs(cwd, *stackFlag, *modeFlag, *jsonOut)
	if err != nil {
		return err
	}
	var gateImgs config.GateImagesConfig
	if eng, lerr := loadEngine(ctx, "", false); lerr == nil {
		gateImgs = eng.Loaded.Config.GateImages
	}
	plan := engine.BuildSetupPlan(ctx, stacks, modeInput, gateImgs, platformRoot)
	if *jsonOut {
		return printJSON(plan)
	}

	printSetupSummary(plan)
	var installedTargets []string
	if !*skipSkill {
		targets, serr := installSetupSkills(*skillTarget, *autoYes)
		if serr != nil {
			return serr
		}
		installedTargets = targets
	}
	if err := persistSetupState(plan, installedTargets); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not save ~/.rtam/install.json: %v\n", err)
	}
	pendingCmds := printSetupPrereqs(plan)
	if len(pendingCmds) > 0 || len(plan.ContainerArgv) > 0 {
		if err := runSetupCommands(ctx, pendingCmds, plan.ContainerArgv, plan.ContainerCmd, platformRoot, *autoYes); err != nil {
			return err
		}
	}
	fmt.Println("\nNext: run `rtam init` inside any service repo (local-only config, no repo files) or `rtam init --team` to commit rtam.yaml for CI. Run `rtam run doctor` anytime for diagnostics.")
	return nil
}

func findPlatformRootOptional(cwd string) (string, error) {
	root, err := engine.FindPlatformRoot(cwd)
	if err != nil {
		return "", err
	}
	return root, nil
}

func resolveSetupInputs(cwd, stackFlag, modeFlag string, jsonOut bool) ([]string, string, error) {
	detected := detectStack(cwd)
	stackInput := stackFlag
	if stackInput == "" {
		if jsonOut {
			stackInput = detected
		} else {
			stackInput = engine.PromptChoice(os.Stdin, os.Stderr,
				"Which language stack(s) do you want to set up? (go, python, dotnet, java, typescript, all)", detected)
		}
	}
	stacks, err := engine.ParseSetupStacks(stackInput)
	if err != nil {
		return nil, "", err
	}
	modeInput := modeFlag
	if modeInput == "" {
		if jsonOut {
			modeInput = "container"
		} else {
			modeInput = engine.PromptChoice(os.Stdin, os.Stderr,
				"Scanner execution mode? (container = shared rtam-gates image, host = optional ~/.rtam/cache/tools fallback)", "container")
		}
	}
	return stacks, modeInput, nil
}

func printSetupSummary(plan *engine.SetupPlan) {
	fmt.Printf("RTAM Setup Plan (stacks=%s, scanner_mode=%s)\n", strings.Join(plan.Stacks, ","), plan.ScannerMode)
	fmt.Println("  Policies: Embedded MIT defaults (OpenGrep + OPA/Conftest) — no manual policy download required.")
	fmt.Println("  AI Skill: Language-agnostic (installed once at user level across all repos).")
	if plan.ScannerMode == "container" {
		fmt.Printf("  Shared Scanners (Container): %s\n", plan.ContainerCmd)
	} else {
		fmt.Println("  Shared Scanners (Host fallback): Provide checksum manifest to `rtam run bootstrap --manifest <path>` (installs into ~/.rtam/cache/tools/).")
	}
}

func installSetupSkills(skillTarget string, autoYes bool) ([]string, error) {
	installSkill := autoYes
	if !installSkill {
		ans := engine.PromptChoice(os.Stdin, os.Stderr,
			fmt.Sprintf("Install universal RTAM skill once at user level (%s)? (Y/n)", skillTarget), "y")
		installSkill = strings.EqualFold(ans, "y") || strings.EqualFold(ans, "yes")
	}
	if !installSkill {
		return nil, nil
	}
	targets, err := engine.ResolveSkillTargets(skillTarget)
	if err != nil {
		return nil, err
	}
	dirs, err := engine.SkillTargetDirs(skillTarget)
	if err != nil {
		return nil, err
	}
	for _, d := range dirs {
		if err := engine.InstallEmbeddedSkill(d); err != nil {
			return nil, err
		}
		fmt.Printf("  installed universal skill to %s\n", d)
	}
	return targets, nil
}

func persistSetupState(plan *engine.SetupPlan, skillTargets []string) error {
	st, err := engine.LoadInstallState()
	if err != nil {
		st = &engine.InstallState{SchemaVersion: 1}
	}
	st.RTAMVersion = strings.TrimPrefix(engine.RTAMVersion, "v")
	st.Stacks = plan.Stacks
	st.ScannerMode = plan.ScannerMode
	if len(skillTargets) > 0 {
		st.SkillTargets = skillTargets
	}
	if hash, herr := engine.EmbeddedSkillHash(); herr == nil {
		st.SkillHash = hash
	}
	return engine.SaveInstallState(st)
}

func printSetupPrereqs(plan *engine.SetupPlan) []string {
	var pending []string
	if plan.ScannerMode == "container" && plan.ContainerRuntime != "" && plan.ContainerCmd != "" {
		pending = append(pending, plan.ContainerCmd)
	}
	fmt.Println("\nPer-Stack Prerequisites:")
	for _, p := range plan.Prerequisites {
		status := "MISSING"
		if p.Installed {
			status = "OK"
		}
		fmt.Printf("  [%s] (%s) %s\n", status, p.Stack, p.Name)
		if !p.Installed {
			if p.InstallCmd != "" {
				fmt.Printf("      install: %s\n", p.InstallCmd)
				pending = append(pending, p.InstallCmd)
			}
			if p.Notes != "" {
				fmt.Printf("      note:    %s\n", p.Notes)
			}
		}
	}
	return pending
}

func runSetupCommands(ctx context.Context, pendingCmds []string, containerArgv [][]string, containerCmd, platformRoot string, autoYes bool) error {
	runNow := autoYes
	if !runNow {
		ans := engine.PromptChoice(os.Stdin, os.Stderr, "\nRun missing setup/install commands now? (y/N)", "n")
		runNow = strings.EqualFold(ans, "y") || strings.EqualFold(ans, "yes")
	}
	if !runNow {
		fmt.Println("\nSkipped tool execution. Re-run `rtam setup --yes` or run the commands above manually, then run `rtam run doctor`.")
		return nil
	}
	for _, argv := range containerArgv {
		if len(argv) == 0 {
			continue
		}
		fmt.Printf("==> %s\n", strings.Join(argv, " "))
		c := exec.CommandContext(ctx, argv[0], argv[1:]...)
		if platformRoot != "" {
			c.Dir = platformRoot
		}
		c.Stdout = os.Stdout
		c.Stderr = os.Stderr
		c.Stdin = os.Stdin
		if err := c.Run(); err != nil {
			return fmt.Errorf("setup step failed (%s): %w", strings.Join(argv, " "), err)
		}
	}
	for _, cmdStr := range pendingCmds {
		if containerCmd != "" && cmdStr == containerCmd && len(containerArgv) > 0 {
			continue
		}
		fmt.Printf("==> %s\n", cmdStr)
		c := exec.CommandContext(ctx, "sh", "-c", cmdStr)
		c.Stdout = os.Stdout
		c.Stderr = os.Stderr
		c.Stdin = os.Stdin
		if err := c.Run(); err != nil {
			return fmt.Errorf("setup step failed (%s): %w", cmdStr, err)
		}
	}
	return nil
}

func cmdUninstall(ctx context.Context, args []string) error {
	fsFlags := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	autoYes := fsFlags.Bool("yes", false, "skip confirmation prompt")
	removeImage := fsFlags.Bool("remove-image", false, "also remove local rtam-gates-{core,dast,ui}:local and ghcr.io/vrajeshshah/rtam-gates-* images")
	removeBinary := fsFlags.Bool("remove-binary", false, "also remove the rtam executable itself if writable")
	jsonOut := fsFlags.Bool("json", false, "emit JSON")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}

	if !*autoYes && !*jsonOut {
		ans := engine.PromptChoice(os.Stdin, os.Stderr,
			"Remove ~/.rtam/ (runs + cache/tools), user-level RTAM skills, and stale RTAM containers? (y/N)", "n")
		if !strings.EqualFold(ans, "y") && !strings.EqualFold(ans, "yes") {
			fmt.Println("Uninstall cancelled.")
			return nil
		}
	}

	res, err := engine.Uninstall(ctx, *removeImage, *removeBinary)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(res)
	}
	fmt.Printf("Cleaned %d path(s):\n", len(res.RemovedPaths))
	for _, p := range res.RemovedPaths {
		fmt.Printf("  - removed %s\n", p)
	}
	if res.RemovedImage != "" {
		fmt.Printf("  - removed container image %s\n", res.RemovedImage)
	}
	if !res.BinaryRemoved && res.BinaryPath != "" {
		fmt.Printf("To remove the binary itself, run: rm %s (or re-run with --remove-binary)\n", res.BinaryPath)
	}
	return nil
}

func cmdEval(ctx context.Context, args []string) error {
	fsFlags := flag.NewFlagSet("eval", flag.ContinueOnError)
	casesDir := fsFlags.String("cases", "evals/cases", "directory containing eval cases")
	comparePath := fsFlags.String("compare", "", "optional baseline eval JSON to check recall/FP regressions")
	jsonOut := fsFlags.Bool("json", false, "emit JSON")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	sc, err := eval.RunSuite(ctx, *casesDir)
	if err != nil {
		return err
	}
	if *jsonOut {
		if err := printJSON(sc); err != nil {
			return err
		}
	} else {
		fmt.Print(eval.RenderMarkdownScorecard(sc))
	}
	if *comparePath != "" {
		raw, rerr := os.ReadFile(*comparePath)
		if rerr != nil {
			return fmt.Errorf("read eval baseline %s: %w", *comparePath, rerr)
		}
		var base eval.Scorecard
		if jerr := json.Unmarshal(raw, &base); jerr != nil {
			return fmt.Errorf("parse eval baseline %s: %w", *comparePath, jerr)
		}
		delta := eval.CompareScorecards(&base, sc)
		fmt.Fprintln(os.Stderr, delta.Summary)
		if delta.Regressed {
			return errors.New(delta.Summary)
		}
	}
	if sc.PassedCases != sc.TotalCases {
		os.Exit(1)
	}
	return nil
}

func loadEngine(ctx context.Context, rootOverride string, ciMode bool) (*engine.Engine, error) {
	return loadEngineForRun(ctx, rootOverride, "", ciMode)
}

func applyDefaultGateImages(cfg *config.RepoConfig) {
	if strings.TrimSpace(cfg.GateImages.Core) == "" || strings.Contains(cfg.GateImages.Core, "REPLACE_WITH_PINNED_DIGEST") {
		cfg.GateImages.Core = engine.DefaultVersionedGateImage(gates.ImageRoleCore)
	}
	if strings.TrimSpace(cfg.GateImages.DAST) == "" || strings.Contains(cfg.GateImages.DAST, "REPLACE_WITH_PINNED_DIGEST") {
		cfg.GateImages.DAST = engine.DefaultVersionedGateImage(gates.ImageRoleDAST)
	}
	if strings.TrimSpace(cfg.GateImages.UI) == "" && strings.TrimSpace(cfg.UI.RunnerImage) == "" {
		cfg.GateImages.UI = engine.DefaultVersionedGateImage(gates.ImageRoleUI)
	}
}

func loadEngineForRun(ctx context.Context, rootOverride, runID string, ciMode bool) (*engine.Engine, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	startDir := cwd
	if rootOverride != "" {
		startDir = rootOverride
	}
	gitClient, err := state.NewGitClient(ctx, startDir)
	if err != nil {
		return nil, err
	}
	loaded, err := config.DiscoverAndLoad(cwd, rootOverride, gitClient.RepoRoot)
	if err != nil {
		return nil, err
	}
	if !ciMode {
		applyDefaultGateImages(&loaded.Config)
	}
	eng := &engine.Engine{
		Git:    gitClient,
		Loaded: loaded,
		CIMode: ciMode,
	}
	baseSHA, err := gitClient.RevParse(ctx, "HEAD")
	if err != nil {
		baseSHA = ""
	}
	allowedGlobs := config.ResolveAllowedRepoGlobs(loaded.ServiceRelDir, loaded.Config.AllowedPaths, nil)
	if runID != "" {
		if store, serr := state.OpenExistingRunStore(gitClient.RepoRoot, runID); serr == nil {
			if unlock, kerr := store.Lock(false); kerr == nil {
				st, _, lerr := store.LoadOrRecover()
				unlock()
				if lerr == nil {
					if st.BaseSHA != "" {
						baseSHA = st.BaseSHA
					}
					if len(st.AllowedPaths) > 0 {
						allowedGlobs = st.AllowedPaths
					}
				}
			}
		}
	}
	eng.Hooks = buildLiveGateHooks(liveHooksOptions{
		Git: gitClient, Loaded: loaded, BaseSHA: baseSHA,
		AllowedGlobs: allowedGlobs, CIMode: ciMode,
	})
	return eng, nil
}

func printJSON(v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}

func shortPrefix(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func parseRunArgs(name string, args []string) (string, string, bool, error) {
	fsFlags := flag.NewFlagSet(name, flag.ContinueOnError)
	runID := fsFlags.String("run-id", "", "run ID")
	root := fsFlags.String("root", "", "service root")
	jsonOut := fsFlags.Bool("json", false, "emit JSON")
	if err := fsFlags.Parse(args); err != nil {
		return "", "", false, err
	}
	if *runID == "" {
		return "", "", false, errors.New("--run-id is required")
	}
	return *runID, *root, *jsonOut, nil
}

func printResponse(resp *engine.Response, asJSON bool) error {
	if asJSON {
		b, err := json.MarshalIndent(resp, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	}
	fmt.Printf("[%s] %s (run_id=%s tier=%d attempt=%d/%d)\n", resp.Stage, resp.Status, resp.RunID, resp.Tier, resp.Attempt, resp.MaxAttempts)
	if len(resp.ActiveGates) > 0 || len(resp.SkippedGates) > 0 {
		fmt.Printf("  gates: active=[%s] skipped=[%s]\n", strings.Join(resp.ActiveGates, ","), strings.Join(resp.SkippedGates, ","))
	}
	if len(resp.TimingsMS) > 0 {
		parts := make([]string, 0, len(resp.TimingsMS))
		for _, k := range gates.SortedTimingKeys(resp.TimingsMS) {
			parts = append(parts, fmt.Sprintf("%s=%dms", k, resp.TimingsMS[k]))
		}
		fmt.Printf("  timings: %s\n", strings.Join(parts, ", "))
	}
	for _, e := range resp.DistilledErrors {
		fmt.Fprintf(os.Stderr, "  - %s\n", e)
	}
	return nil
}

func resolveCIBaseSHA(ctx context.Context, git *state.GitClient, baseFlag string) (string, error) {
	if baseFlag != "" {
		return git.RevParse(ctx, baseFlag)
	}
	if evPath := os.Getenv("GITHUB_EVENT_PATH"); evPath != "" {
		if raw, err := os.ReadFile(evPath); err == nil {
			var ev struct {
				Before      string `json:"before"`
				PullRequest struct {
					Base struct {
						SHA string `json:"sha"`
					} `json:"base"`
				} `json:"pull_request"`
				MergeGroup struct {
					BaseSHA string `json:"base_sha"`
				} `json:"merge_group"`
			}
			if json.Unmarshal(raw, &ev) == nil {
				if ev.PullRequest.Base.SHA != "" {
					return ev.PullRequest.Base.SHA, nil
				}
				if ev.MergeGroup.BaseSHA != "" {
					return ev.MergeGroup.BaseSHA, nil
				}
				if ev.Before != "" && ev.Before != strings.Repeat("0", 40) {
					return ev.Before, nil
				}
			}
		}
	}
	if sha := os.Getenv("CI_MERGE_REQUEST_DIFF_BASE_SHA"); sha != "" {
		return git.RevParse(ctx, sha)
	}
	if baseRef := os.Getenv("GITHUB_BASE_REF"); baseRef != "" {
		if sha, merr := git.MergeBase(ctx, "HEAD", "origin/"+baseRef); merr == nil {
			return sha, nil
		}
	}
	return "", errors.New("cannot resolve BASE_SHA (pass --base <sha>)")
}

func detectStack(dir string) string {
	if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
		return "go"
	}
	if _, err := os.Stat(filepath.Join(dir, "pyproject.toml")); err == nil {
		return "python"
	}
	if _, err := os.Stat(filepath.Join(dir, "pom.xml")); err == nil {
		return "java"
	}
	if _, err := os.Stat(filepath.Join(dir, "build.gradle")); err == nil {
		return "java"
	}
	if _, err := os.Stat(filepath.Join(dir, "build.gradle.kts")); err == nil {
		return "java"
	}
	if matches, err := filepath.Glob(filepath.Join(dir, "*.csproj")); err == nil && len(matches) > 0 {
		return "dotnet"
	}
	if _, err := os.Stat(filepath.Join(dir, "tsconfig.json")); err == nil {
		return "typescript"
	}
	if _, err := os.Stat(filepath.Join(dir, "package.json")); err == nil {
		return "typescript"
	}
	return "go"
}
