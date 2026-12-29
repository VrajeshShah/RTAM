package engine

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
	gateRuntime "github.com/rtam-dev/rtam/internal/gates/runtime"
	"github.com/rtam-dev/rtam/internal/state"
	"github.com/rtam-dev/rtam/templates"
)

// SetupPrerequisite describes one host or container dependency for a chosen stack.
type SetupPrerequisite struct {
	Stack      string `json:"stack"`
	Name       string `json:"name"`
	Installed  bool   `json:"installed"`
	InstallCmd string `json:"install_cmd"`
	Notes      string `json:"notes,omitempty"`
}

// SetupPlan summarizes stack-specific and scanner dependencies for `rtam setup`.
type SetupPlan struct {
	Stacks           []string            `json:"stacks"`
	ScannerMode      string              `json:"scanner_mode"` // container | host
	ContainerRuntime string              `json:"container_runtime,omitempty"`
	ContainerCmd     string              `json:"container_cmd,omitempty"`
	ContainerArgv    [][]string          `json:"-"`
	Prerequisites    []SetupPrerequisite `json:"prerequisites"`
}

var reValidOCIImageRef = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}$`)

type stackPrereqSpec struct {
	name       string
	binary     string
	installCmd string
	notes      string
}

var stackPrereqTable = map[string][]stackPrereqSpec{
	"go": {
		{name: "go", binary: "go", notes: "Install Go 1.23+ from https://go.dev/dl/ or mise"},
		{name: "golangci-lint", binary: "golangci-lint", installCmd: "go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest"},
		{name: "staticcheck", binary: "staticcheck", installCmd: "go install honnef.co/go/tools/cmd/staticcheck@latest"},
		{name: "govulncheck", binary: "govulncheck", installCmd: "go install golang.org/x/vuln/cmd/govulncheck@latest"},
		{name: "gremlins (Tier 2 mutation)", binary: "gremlins", installCmd: "go install github.com/go-gremlins/gremlins/cmd/gremlins@latest"},
	},
	"python": {
		{name: "python3", binary: "python3", notes: "Install Python 3.11+ via uv, pyenv, or python.org"},
		{name: "ruff", binary: "ruff", installCmd: "pip install --user ruff"},
		{name: "vulture", binary: "vulture", installCmd: "pip install --user vulture"},
		{name: "mypy", binary: "mypy", installCmd: "pip install --user mypy"},
		{name: "pip-audit", binary: "pip-audit", installCmd: "pip install --user pip-audit"},
		{name: "pytest", binary: "pytest", installCmd: "pip install --user pytest pytest-cov hypothesis"},
		{name: "mutmut (Tier 2 mutation)", binary: "mutmut", installCmd: "pip install --user mutmut"},
	},
	"dotnet": {
		{name: "dotnet SDK", binary: "dotnet", notes: "Install .NET 8/9 SDK from https://dot.net/download"},
		{name: "dotnet-stryker (Tier 2 mutation)", binary: "dotnet-stryker", installCmd: "dotnet tool install -g dotnet-stryker"},
	},
	"java": {
		{name: "java (JDK)", binary: "java", notes: "Install JDK 17+ (Temurin/OpenJDK); Maven/Gradle wrappers provide Spotless/Checkstyle/PMD/SpotBugs/JaCoCo/PITest"},
		{name: "mvn (or ./mvnw)", binary: "mvn", notes: "Use repo ./mvnw or install Maven"},
	},
	"typescript": {
		{name: "node", binary: "node", notes: "Install Node.js 20/22 LTS from https://nodejs.org"},
		{name: "npm", binary: "npm", notes: "Bundled with Node.js (runs tsc, vitest, eslint/biome, npm audit)"},
	},
}

// ParseSetupStacks expands "all" or a comma-separated stack list into canonical ordered stacks.
func ParseSetupStacks(input string) ([]string, error) {
	norm := strings.ToLower(strings.TrimSpace(input))
	if norm == "" || norm == "all" {
		return []string{"go", "python", "dotnet", "java", "typescript"}, nil
	}
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(norm, ",") {
		s := strings.TrimSpace(part)
		if s == "" {
			continue
		}
		if s == "c#" || s == "csharp" {
			s = "dotnet"
		}
		if s == "ts" || s == "js" || s == "javascript" || s == "node" || s == "bun" {
			s = "typescript"
		}
		if _, ok := stackPrereqTable[s]; !ok {
			return nil, fmt.Errorf("unsupported stack %q (choose go, python, dotnet, java, typescript, or all)", s)
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no valid stacks selected")
	}
	return out, nil
}

// BuildSetupPlan inspects host tools + container runtime for the selected stacks and scanner mode.
func BuildSetupPlan(ctx context.Context, stacks []string, mode string, imgs config.GateImagesConfig, platformRoot string) *SetupPlan {
	if mode != "host" {
		mode = "container"
	}
	plan := &SetupPlan{
		Stacks:      stacks,
		ScannerMode: mode,
	}
	if env, err := gateRuntime.DetectContainerEnv(ctx); err == nil {
		plan.ContainerRuntime = env.Binary
		if mode == "container" {
			if platformRoot != "" {
				plan.ContainerArgv = [][]string{
					{env.Binary, "build", "-f", "containers/gate-runner/Containerfile.core", "-t", "rtam-gates-core:local", "containers/gate-runner"},
					{env.Binary, "build", "-f", "containers/gate-runner/Containerfile.dast", "-t", "rtam-gates-dast:local", "containers/gate-runner"},
				}
				plan.ContainerCmd = fmt.Sprintf(
					"%s build -f containers/gate-runner/Containerfile.core -t rtam-gates-core:local containers/gate-runner && %s build -f containers/gate-runner/Containerfile.dast -t rtam-gates-dast:local containers/gate-runner",
					env.Binary, env.Binary,
				)
			} else if coreRef := strings.TrimSpace(imgs.Core); coreRef != "" {
				if reValidOCIImageRef.MatchString(coreRef) {
					plan.ContainerArgv = [][]string{{env.Binary, "pull", coreRef}}
					plan.ContainerCmd = fmt.Sprintf("%s pull %s", env.Binary, coreRef)
				} else {
					fallback := DefaultVersionedGateImage(gates.ImageRoleCore)
					plan.ContainerArgv = [][]string{{env.Binary, "pull", fallback}}
					plan.ContainerCmd = fmt.Sprintf("%s pull %s", env.Binary, fallback)
				}
			} else {
				defImg := DefaultVersionedGateImage(gates.ImageRoleCore)
				plan.ContainerArgv = [][]string{{env.Binary, "pull", defImg}}
				plan.ContainerCmd = fmt.Sprintf("%s pull %s", env.Binary, defImg)
			}
		}
	} else if mode == "container" {
		plan.ContainerCmd = "Install Podman or Docker first (or re-run `rtam setup --mode host` with a signed manifest)"
	}

	for _, st := range stacks {
		for _, spec := range stackPrereqTable[st] {
			_, err := exec.LookPath(spec.binary)
			plan.Prerequisites = append(plan.Prerequisites, SetupPrerequisite{
				Stack:      st,
				Name:       spec.name,
				Installed:  err == nil,
				InstallCmd: spec.installCmd,
				Notes:      spec.notes,
			})
		}
	}
	return plan
}

// PromptChoice reads a single line from in without over-reading buffered/piped input,
// returning defVal when input is empty or EOF is reached before any text.
func PromptChoice(in io.Reader, out io.Writer, prompt, defVal string) string {
	_, _ = fmt.Fprintf(out, "%s [%s]: ", prompt, defVal)
	var line string
	if br, ok := in.(*bufio.Reader); ok {
		l, err := br.ReadString('\n')
		if err != nil && len(l) == 0 {
			return defVal
		}
		line = l
	} else {
		var buf []byte
		var b [1]byte
		for {
			n, err := in.Read(b[:])
			if n > 0 {
				if b[0] == '\n' {
					break
				}
				buf = append(buf, b[0])
			}
			if err != nil {
				break
			}
		}
		if len(buf) == 0 {
			return defVal
		}
		line = string(buf)
	}
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return defVal
	}
	return trimmed
}

// SkillTargetDirs resolves user-level skill paths for supported AI harnesses.
// Repo-level skills are intentionally unsupported; skills live once at user level.
func SkillTargetDirs(target string) ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	targets, err := ResolveSkillTargets(target)
	if err != nil {
		return nil, err
	}
	dirs := make([]string, 0, len(targets))
	for _, t := range targets {
		dir, ok := userSkillPaths(t, home)
		if !ok {
			continue
		}
		dirs = append(dirs, dir)
	}
	return dirs, nil
}

// InstallEmbeddedSkill writes the universal language-agnostic SKILL.md and steps/ into destDir.
func InstallEmbeddedSkill(destDir string) error {
	return fs.WalkDir(templates.FS, "skills/rtam", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel := strings.TrimPrefix(p, "skills/rtam")
		rel = strings.TrimPrefix(rel, "/")
		target := destDir
		if rel != "" {
			target = filepath.Join(destDir, filepath.FromSlash(rel))
		}
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := templates.FS.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
}

// UninstallResult summarizes all state, skill, and container artifacts removed by `rtam uninstall`.
type UninstallResult struct {
	OK            bool     `json:"ok"`
	RemovedPaths  []string `json:"removed_paths"`
	RemovedImage  string   `json:"removed_image,omitempty"`
	BinaryPath    string   `json:"binary_path,omitempty"`
	BinaryRemoved bool     `json:"binary_removed"`
}

// Uninstall cleanly removes ~/.rtam/ (runs, cache/tools, reports, snapshots),
// user-level RTAM skill installs, stale rtam-run-id container resources, and optionally the local image/binary.
func Uninstall(ctx context.Context, removeImage, removeBinary bool) (*UninstallResult, error) {
	rtamHome, err := state.RTAMHome()
	if err != nil {
		return nil, err
	}
	if err := ensureNoActiveRunLocks(rtamHome); err != nil {
		return nil, err
	}
	res := &UninstallResult{OK: true}
	if env, cerr := gateRuntime.DetectContainerEnv(ctx); cerr == nil {
		pruneRTAMContainerResources(ctx, env)
		if removeImage && removeLocalGateImage(ctx, env) {
			res.RemovedImage = "rtam-gates:local"
		}
	}
	if _, err := os.Stat(rtamHome); err == nil {
		if err := os.RemoveAll(rtamHome); err != nil {
			return nil, fmt.Errorf("remove %s: %w", rtamHome, err)
		}
		res.RemovedPaths = append(res.RemovedPaths, rtamHome)
	}
	removedSkills, err := removeUserSkillInstalls()
	if err != nil {
		return nil, err
	}
	res.RemovedPaths = append(res.RemovedPaths, removedSkills...)
	removeSelfExecutable(res, removeBinary)
	return res, nil
}

func ensureNoActiveRunLocks(rtamHome string) error {
	projectsRoot := filepath.Join(rtamHome, "projects")
	projDirs, err := os.ReadDir(projectsRoot)
	if err != nil {
		return nil
	}
	for _, pd := range projDirs {
		if !pd.IsDir() {
			continue
		}
		runsRoot := filepath.Join(projectsRoot, pd.Name(), "runs")
		if err := checkRepoRunLocks(rtamHome, runsRoot, pd.Name()); err != nil {
			return err
		}
	}
	return nil
}

func checkRepoRunLocks(rtamHome, runsRoot, repoID string) error {
	runDirs, err := os.ReadDir(runsRoot)
	if err != nil {
		return nil
	}
	for _, runEntry := range runDirs {
		if !runEntry.IsDir() {
			continue
		}
		runDir := filepath.Join(runsRoot, runEntry.Name())
		if _, err := os.Stat(filepath.Join(runDir, "run.lock")); os.IsNotExist(err) {
			continue
		}
		store := &state.Store{
			RootDir: rtamHome, RepoID: repoID, RunID: runEntry.Name(),
			RunDir: runDir,
		}
		unlock, lerr := store.Lock(true)
		if lerr != nil {
			return fmt.Errorf("cannot uninstall while run %s is active: %w", runEntry.Name(), lerr)
		}
		unlock()
	}
	return nil
}

// DefaultVersionedGateImage returns ghcr.io/vrajeshshah/rtam-gates-<role>:<rtam version>
// (or :latest for unversioned dev builds).
func DefaultVersionedGateImage(role string) string {
	return gates.DefaultImageForRole(role, RTAMVersion)
}

// ResolveDefaultGateImages detects locally cached @sha256: RepoDigests for each role
// (core, dast, ui), falling back to DefaultVersionedGateImage(role) when uncached.
func ResolveDefaultGateImages(ctx context.Context) config.GateImagesConfig {
	out := config.GateImagesConfig{
		Core: DefaultVersionedGateImage(gates.ImageRoleCore),
		DAST: DefaultVersionedGateImage(gates.ImageRoleDAST),
		UI:   DefaultVersionedGateImage(gates.ImageRoleUI),
	}
	env, err := gateRuntime.DetectContainerEnv(ctx)
	if err != nil {
		return out
	}
	if d := resolveRoleDigest(ctx, env, gates.ImageRoleCore); d != "" {
		out.Core = d
	}
	if d := resolveRoleDigest(ctx, env, gates.ImageRoleDAST); d != "" {
		out.DAST = d
	}
	if d := resolveRoleDigest(ctx, env, gates.ImageRoleUI); d != "" {
		out.UI = d
	}
	return out
}

func resolveRoleDigest(ctx context.Context, env *gateRuntime.ContainerEnv, role string) string {
	repo := gates.ImageRepoForRole(role)
	candidates := []string{DefaultVersionedGateImage(role)}
	if RTAMVersion != "" && RTAMVersion != "dev" && RTAMVersion != "latest" {
		candidates = append(candidates, repo+":latest")
	}
	for _, ref := range candidates {
		if digest := inspectImageRepoDigest(ctx, env, ref, repo); digest != "" {
			return digest
		}
	}
	for _, ref := range findCachedRoleImageRefs(ctx, env, repo) {
		if digest := inspectImageRepoDigest(ctx, env, ref, repo); digest != "" {
			return digest
		}
	}
	return ""
}

func inspectImageRepoDigest(ctx context.Context, env *gateRuntime.ContainerEnv, ref, repo string) string {
	cmd := exec.CommandContext(ctx, env.Binary, "image", "inspect", "--format", "{{range .RepoDigests}}{{.}}\n{{end}}", ref)
	cmd.Env = env.SubprocessEnv()
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return selectRepoDigest(string(out), repo)
}

func selectRepoDigest(raw, repo string) string {
	if repo != "" {
		for _, line := range strings.Split(raw, "\n") {
			d := strings.TrimSpace(line)
			if strings.HasPrefix(d, repo+"@sha256:") {
				return d
			}
		}
	}
	for _, line := range strings.Split(raw, "\n") {
		d := strings.TrimSpace(line)
		if strings.Contains(d, "@sha256:") {
			return d
		}
	}
	return ""
}

func findCachedRoleImageRefs(ctx context.Context, env *gateRuntime.ContainerEnv, repo string) []string {
	cmd := exec.CommandContext(ctx, env.Binary, "images", "--format", "{{.Repository}}:{{.Tag}}")
	cmd.Env = env.SubprocessEnv()
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	var refs []string
	for _, line := range strings.Split(string(out), "\n") {
		ref := strings.TrimSpace(line)
		if strings.HasPrefix(ref, repo+":") && !strings.HasSuffix(ref, ":<none>") {
			refs = append(refs, ref)
		}
	}
	return refs
}

func removeLocalGateImage(ctx context.Context, env *gateRuntime.ContainerEnv) bool {
	removedAny := false
	targets := []string{
		"rtam-gates-core:local",
		"rtam-gates-dast:local",
		"rtam-gates-ui:local",
		"rtam-gates:local",
	}
	listCmd := exec.CommandContext(ctx, env.Binary, "images", "--format", "{{.Repository}}:{{.Tag}}")
	listCmd.Env = env.SubprocessEnv()
	if out, err := listCmd.Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			ref := strings.TrimSpace(line)
			if strings.HasPrefix(ref, gates.GateImageRepoPrefix) || strings.HasPrefix(ref, "ghcr.io/vrajeshshah/rtam-gates:") {
				targets = append(targets, ref)
			}
		}
	}
	for _, img := range targets {
		cmd := exec.CommandContext(ctx, env.Binary, "rmi", "-f", img)
		cmd.Env = env.SubprocessEnv()
		if cmd.Run() == nil {
			removedAny = true
		}
	}
	return removedAny
}

func removeUserSkillInstalls() ([]string, error) {
	skillDirs, err := SkillTargetDirs("all")
	if err != nil {
		return nil, nil
	}
	var removed []string
	for _, sd := range skillDirs {
		if _, serr := os.Stat(sd); serr != nil {
			continue
		}
		if rerr := os.RemoveAll(sd); rerr != nil {
			return nil, fmt.Errorf("remove skill %s: %w", sd, rerr)
		}
		removed = append(removed, sd)
	}
	return removed, nil
}

func removeSelfExecutable(res *UninstallResult, removeBinary bool) {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	res.BinaryPath = exe
	if removeBinary {
		if rerr := os.Remove(exe); rerr == nil {
			res.BinaryRemoved = true
			res.RemovedPaths = append(res.RemovedPaths, exe)
		}
	}
}

func pruneRTAMContainerResources(ctx context.Context, env *gateRuntime.ContainerEnv) {
	for _, spec := range []struct {
		listArgs []string
		rmCmd    []string
	}{
		{[]string{"ps", "-aq", "--filter", "label=rtam-run-id"}, []string{"rm", "-f"}},
		{[]string{"network", "ls", "-q", "--filter", "label=rtam-run-id"}, []string{"network", "rm"}},
		{[]string{"volume", "ls", "-q", "--filter", "label=rtam-run-id"}, []string{"volume", "rm", "-f"}},
	} {
		listCmd := exec.CommandContext(ctx, env.Binary, spec.listArgs...)
		listCmd.Env = env.SubprocessEnv()
		out, err := listCmd.Output()
		if err != nil {
			continue
		}
		ids := strings.Fields(string(out))
		if len(ids) == 0 {
			continue
		}
		rmArgs := append(spec.rmCmd, ids...)
		rmCmd := exec.CommandContext(ctx, env.Binary, rmArgs...)
		rmCmd.Env = env.SubprocessEnv()
		_ = rmCmd.Run()
	}
}
