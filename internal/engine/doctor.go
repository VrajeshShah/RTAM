package engine

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
	gateRuntime "github.com/rtam-dev/rtam/internal/gates/runtime"
	"github.com/rtam-dev/rtam/internal/state"
)

// DoctorCheck represents one pre-flight diagnostic item.
type DoctorCheck struct {
	Name          string `json:"name"`
	Status        string `json:"status"`         // OK | WARN | FALLBACK | FAIL
	TrustBoundary string `json:"trust_boundary"` // HOST | CONTAINER
	Detail        string `json:"detail"`
}

// DoctorReport aggregates pre-flight diagnostics for rtam doctor.
type DoctorReport struct {
	OK     bool          `json:"ok"`
	Checks []DoctorCheck `json:"checks"`
}

var scannerTools = []string{
	"opengrep", "gitleaks", "osv-scanner", "oasdiff", "buf",
	"conftest", "jscpd", "lizard", "schemathesis", "zap-baseline.py", "nuclei",
}

// RunDoctor executes pre-flight diagnostics across Git, container runtime, pinned image, scanners, stale resources, and SDKs.
func RunDoctor(ctx context.Context, cfg *config.RepoConfig) *DoctorReport {
	return RunDoctorForRepo(ctx, cfg, "")
}

// RunDoctorForRepo executes pre-flight diagnostics including config resolution and shadow warnings for repoRoot.
func RunDoctorForRepo(ctx context.Context, cfg *config.RepoConfig, repoRoot string) *DoctorReport {
	rep := &DoctorReport{OK: true}

	// 1. Git check.
	if out, err := exec.CommandContext(ctx, "git", "--version").Output(); err != nil {
		rep.Checks = append(rep.Checks, DoctorCheck{Name: "git", Status: "FAIL", TrustBoundary: "HOST", Detail: "git not found"})
		rep.OK = false
	} else {
		rep.Checks = append(rep.Checks, DoctorCheck{Name: "git", Status: "OK", TrustBoundary: "HOST", Detail: strings.TrimSpace(string(out))})
	}

	// 2. Container runtime & stale rtam-run-id resources.
	env, cerr := gateRuntime.DetectContainerEnv(ctx)
	var gateImgs config.GateImagesConfig
	stack := ""
	if cfg != nil {
		gateImgs = cfg.GateImages
		stack = cfg.Stack
	}
	if cerr != nil {
		rep.Checks = append(rep.Checks, DoctorCheck{Name: "container_runtime", Status: "WARN", TrustBoundary: "CONTAINER", Detail: cerr.Error()})
	} else {
		status := "OK"
		if env.Binary == "docker" {
			status = "FALLBACK"
		}
		rep.Checks = append(rep.Checks, DoctorCheck{
			Name:          "container_runtime",
			Status:        status,
			TrustBoundary: "CONTAINER",
			Detail:        fmt.Sprintf("binary=%s rootless=%v selinux=%q", env.Binary, env.Rootless, env.SELinuxSuffix),
		})
		stale := countStaleResources(ctx, env)
		if stale > 0 {
			rep.Checks = append(rep.Checks, DoctorCheck{
				Name:          "stale_containers",
				Status:        "WARN",
				TrustBoundary: "CONTAINER",
				Detail:        fmt.Sprintf("%d stale rtam-run-id resource(s) found (run `rtam clean`)", stale),
			})
		} else {
			rep.Checks = append(rep.Checks, DoctorCheck{Name: "stale_containers", Status: "OK", TrustBoundary: "CONTAINER", Detail: "0 stale resources"})
		}
	}

	// 3. Pinned gate_images digest check (per role).
	rep.Checks = append(rep.Checks, checkGateImagePins(gateImgs)...)
	if repoRoot != "" {
		rep.Checks = append(rep.Checks, checkConfigResolution(repoRoot)...)
	}

	// 4. Per-tool resolution mode using each tool's role-based image.
	for _, tool := range scannerTools {
		role := gates.RoleForTool(tool)
		img := gateImgs.Core
		if role == gates.ImageRoleDAST {
			img = gateImgs.DAST
		}
		res, err := gates.ResolveTool(ctx, gates.ToolSpec{Name: tool}, img, false)
		if err != nil {
			rep.Checks = append(rep.Checks, DoctorCheck{Name: "tool:" + tool, Status: "FAIL", TrustBoundary: "CONTAINER", Detail: err.Error()})
			rep.OK = false
			continue
		}
		if res.Mode == gates.ModeContainer {
			rep.Checks = append(rep.Checks, DoctorCheck{Name: "tool:" + tool, Status: "FALLBACK", TrustBoundary: "CONTAINER", Detail: "container fallback via " + res.ContainerRuntime})
		} else {
			rep.Checks = append(rep.Checks, DoctorCheck{Name: "tool:" + tool, Status: "OK", TrustBoundary: "HOST", Detail: res.BinaryPath})
		}
	}

	// 5. Host language SDK compatibility check.
	rep.Checks = append(rep.Checks, checkStackSDK(ctx, stack)...)

	// 6. Install manifest, user-level skill drift, legacy layout check, wiki health, and cached image version parity.
	rep.Checks = append(rep.Checks, collectDoctorPostChecks(ctx, repoRoot, env, cerr == nil)...)
	return rep
}

func collectDoctorPostChecks(ctx context.Context, repoRoot string, env *gateRuntime.ContainerEnv, hasRuntime bool) []DoctorCheck {
	checks := append(checkInstallStateAndSkills(), checkLegacyRTAMLayout()...)
	wikiRoot := repoRoot
	if wikiRoot == "" {
		if cwd, werr := os.Getwd(); werr == nil {
			wikiRoot = cwd
		}
	}
	if wikiRoot != "" {
		if sc := checkStateDirSandbox(ctx, wikiRoot); sc != nil {
			checks = append(checks, *sc)
		}
		if wc := checkWikiHealth(ctx, wikiRoot); wc != nil {
			checks = append(checks, *wc)
		}
	}
	if hasRuntime {
		checks = append(checks, checkCachedImageParity(ctx, env)...)
	}
	return checks
}

func checkStateDirSandbox(ctx context.Context, repoRoot string) *DoctorCheck {
	id, projDir, err := config.ProjectDir(ctx, repoRoot)
	if err != nil {
		return nil
	}
	return &DoctorCheck{
		Name:          "state_dir",
		Status:        "OK",
		TrustBoundary: "HOST",
		Detail:        fmt.Sprintf("project=%s dir=%s (allowlist %s and ~/.rtam/epics in agent sandboxes to avoid repeated write prompts)", id, projDir, projDir),
	}
}

func checkWikiHealth(ctx context.Context, repoRoot string) *DoctorCheck {
	id, dir, err := WikiDir(ctx, repoRoot)
	if err != nil || !isDir(dir) {
		return nil
	}
	if issues := LintWiki(ctx, repoRoot); len(issues) > 0 {
		return &DoctorCheck{
			Name: "wiki", Status: "WARN", TrustBoundary: "HOST",
			Detail: fmt.Sprintf("wiki %s has %d issue(s): %s", id, len(issues), strings.Join(issues, "; ")),
		}
	}
	return &DoctorCheck{
		Name: "wiki", Status: "OK", TrustBoundary: "HOST",
		Detail: fmt.Sprintf("wiki %s healthy (within caps, citations valid)", id),
	}
}

func checkGateImagePins(gateImgs config.GateImagesConfig) []DoctorCheck {
	var checks []DoctorCheck
	for _, pair := range []struct{ role, img string }{
		{gates.ImageRoleCore, gateImgs.Core},
		{gates.ImageRoleDAST, gateImgs.DAST},
		{gates.ImageRoleUI, gateImgs.UI},
	} {
		if pair.img == "" {
			continue
		}
		if gates.IsPinnedGateImage(pair.img) {
			checks = append(checks, DoctorCheck{Name: "gate_image:" + pair.role, Status: "OK", TrustBoundary: "CONTAINER", Detail: pair.img})
		} else {
			checks = append(checks, DoctorCheck{
				Name: "gate_image:" + pair.role, Status: "WARN", TrustBoundary: "CONTAINER",
				Detail: fmt.Sprintf("gate_images.%s %q lacks a pinned version tag (e.g. :2.0.0) or @sha256: digest (required in --ci mode)", pair.role, pair.img),
			})
		}
	}
	return checks
}

func checkInstallStateAndSkills() []DoctorCheck {
	var checks []DoctorCheck
	curVer := strings.TrimPrefix(RTAMVersion, "v")
	st, err := LoadInstallState()
	if err != nil {
		checks = append(checks, DoctorCheck{
			Name: "install_state", Status: "WARN", TrustBoundary: "HOST",
			Detail: "missing ~/.rtam/install.json (run `rtam setup` once to record skill targets)",
		})
	} else if st.RTAMVersion != "" && strings.TrimPrefix(st.RTAMVersion, "v") != curVer {
		checks = append(checks, DoctorCheck{
			Name: "install_state", Status: "WARN", TrustBoundary: "HOST",
			Detail: fmt.Sprintf("install.json records %s, running binary is %s (run `rtam upgrade --sync-skills-only`)", st.RTAMVersion, curVer),
		})
	} else {
		checks = append(checks, DoctorCheck{
			Name: "install_state", Status: "OK", TrustBoundary: "HOST",
			Detail: fmt.Sprintf("rtam_version=%s targets=%s", st.RTAMVersion, strings.Join(st.SkillTargets, ",")),
		})
	}
	checks = append(checks, checkUserSkillsDrift(st))
	return checks
}

func checkUserSkillsDrift(st *InstallState) DoctorCheck {
	home, err := os.UserHomeDir()
	if err != nil {
		return DoctorCheck{Name: "skills", Status: "WARN", TrustBoundary: "HOST", Detail: err.Error()}
	}
	var targets []string
	if st != nil && len(st.SkillTargets) > 0 {
		targets = st.SkillTargets
	} else {
		targets = DetectExistingUserSkillTargets()
	}
	if len(targets) == 0 {
		return DoctorCheck{
			Name: "skills", Status: "WARN", TrustBoundary: "HOST",
			Detail: "no user-level RTAM skills installed (run `rtam setup` once)",
		}
	}
	wantHash, herr := EmbeddedSkillHash()
	if herr != nil {
		return DoctorCheck{Name: "skills", Status: "WARN", TrustBoundary: "HOST", Detail: herr.Error()}
	}
	var drift []string
	for _, t := range targets {
		dir, ok := userSkillPaths(t, home)
		if !ok {
			continue
		}
		gotHash, derr := DirSkillHash(dir)
		if derr != nil {
			drift = append(drift, t+":missing")
		} else if gotHash != wantHash {
			drift = append(drift, t+":outdated")
		}
	}
	if len(drift) > 0 {
		return DoctorCheck{
			Name: "skills", Status: "WARN", TrustBoundary: "HOST",
			Detail: fmt.Sprintf("skill drift detected (%s) — run `rtam upgrade --sync-skills-only`", strings.Join(drift, ", ")),
		}
	}
	return DoctorCheck{
		Name: "skills", Status: "OK", TrustBoundary: "HOST",
		Detail: fmt.Sprintf("all %d user-level skill target(s) match %s", len(targets), RTAMVersion),
	}
}

func checkCachedImageParity(ctx context.Context, env *gateRuntime.ContainerEnv) []DoctorCheck {
	curVer := strings.TrimPrefix(RTAMVersion, "v")
	var checks []DoctorCheck
	for _, role := range gates.AllImageRoles {
		wantRef := gates.DefaultImageForRole(role, curVer)
		cmd := exec.CommandContext(ctx, env.Binary, "image", "inspect", wantRef, "--format", "{{index .Config.Labels \"org.opencontainers.image.version\"}}")
		cmd.Env = env.SubprocessEnv()
		out, err := cmd.Output()
		if err != nil {
			continue
		}
		labelVer := strings.TrimPrefix(strings.TrimSpace(string(out)), "v")
		if labelVer != "" && labelVer != curVer {
			checks = append(checks, DoctorCheck{
				Name: "image_version:" + role, Status: "WARN", TrustBoundary: "CONTAINER",
				Detail: fmt.Sprintf("%s has label version %q (expected %q); re-pull or remove stale local image", wantRef, labelVer, curVer),
			})
		} else {
			checks = append(checks, DoctorCheck{
				Name: "image_version:" + role, Status: "OK", TrustBoundary: "CONTAINER", Detail: wantRef,
			})
		}
	}
	return checks
}

func checkStackSDK(ctx context.Context, stack string) []DoctorCheck {
	var checks []DoctorCheck
	addCmd := func(name, bin string, args ...string) {
		if _, err := exec.LookPath(bin); err != nil {
			checks = append(checks, DoctorCheck{Name: "sdk:" + name, Status: "WARN", TrustBoundary: "HOST", Detail: bin + " not in PATH"})
			return
		}
		out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput()
		if err != nil {
			checks = append(checks, DoctorCheck{Name: "sdk:" + name, Status: "WARN", TrustBoundary: "HOST", Detail: strings.TrimSpace(string(out))})
			return
		}
		firstLine := strings.Split(strings.TrimSpace(string(out)), "\n")[0]
		checks = append(checks, DoctorCheck{Name: "sdk:" + name, Status: "OK", TrustBoundary: "HOST", Detail: firstLine})
	}

	switch stack {
	case "go":
		addCmd("go", "go", "version")
	case "python":
		addCmd("python", "python3", "--version")
	case "dotnet":
		addCmd("dotnet", "dotnet", "--version")
	case "java":
		addCmd("java", "java", "-version")
	case "typescript":
		addCmd("node", "node", "--version")
	default:
		addCmd("go", "go", "version")
	}
	return checks
}

func countStaleResources(ctx context.Context, env *gateRuntime.ContainerEnv) int {
	total := 0
	for _, args := range [][]string{
		{"ps", "-aq", "--filter", "label=rtam-run-id"},
		{"network", "ls", "-q", "--filter", "label=rtam-run-id"},
		{"volume", "ls", "-q", "--filter", "label=rtam-run-id"},
	} {
		cmd := exec.CommandContext(ctx, env.Binary, args...)
		cmd.Env = env.SubprocessEnv()
		if out, err := cmd.Output(); err == nil {
			total += len(strings.Fields(string(out)))
		}
	}
	return total
}

// BootstrapTool describes one pinned downloadable native tool for `rtam bootstrap`.
type BootstrapTool struct {
	Name       string `json:"name"`
	URL        string `json:"url"`
	SHA256     string `json:"sha256"`
	BinaryName string `json:"binary_name,omitempty"`
}

// InstallVerifiedTool downloads (or copies from file://) a binary or archive into ~/.rtam/cache/tools/<name> after SHA-256 verification.
func InstallVerifiedTool(ctx context.Context, tool BootstrapTool) (string, error) {
	rtamHome, err := state.RTAMHome()
	if err != nil {
		return "", err
	}
	toolsDir := filepath.Join(rtamHome, "cache", "tools")
	if err := os.MkdirAll(toolsDir, state.DirPerm); err != nil {
		return "", err
	}

	var data []byte
	if strings.HasPrefix(tool.URL, "file://") {
		data, err = os.ReadFile(strings.TrimPrefix(tool.URL, "file://"))
		if err != nil {
			return "", err
		}
	} else {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, tool.URL, nil)
		if err != nil {
			return "", err
		}
		client := &http.Client{Timeout: 60 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode >= 300 {
			return "", fmt.Errorf("download %s returned HTTP %d", tool.Name, resp.StatusCode)
		}
		data, err = io.ReadAll(resp.Body)
		if err != nil {
			return "", err
		}
	}

	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if !strings.EqualFold(got, tool.SHA256) {
		return "", fmt.Errorf("BOOTSTRAP_SHA256_MISMATCH (%s): got %s, want %s", tool.Name, got, tool.SHA256)
	}

	binName := tool.BinaryName
	if binName == "" {
		binName = tool.Name
	}
	extracted, err := extractToolBinaryIfArchive(tool.URL, binName, data)
	if err != nil {
		return "", err
	}

	dest, err := safeBootstrapDest(toolsDir, tool.Name)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(dest, extracted, 0o755); err != nil {
		return "", err
	}
	return dest, nil
}

func safeBootstrapDest(toolsDir, name string) (string, error) {
	if strings.ContainsAny(name, `/\`) || name == "" || name == "." || name == ".." || strings.Contains(name, "..") {
		return "", fmt.Errorf("invalid bootstrap tool name %q", name)
	}
	dest := filepath.Join(toolsDir, name)
	if rel, rerr := filepath.Rel(toolsDir, dest); rerr != nil || rel == "." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("bootstrap tool name %q escapes tools dir", name)
	}
	return dest, nil
}

func extractToolBinaryIfArchive(srcURL, binName string, data []byte) ([]byte, error) {
	lowerURL := strings.ToLower(srcURL)
	if isGzipArchive(lowerURL, data) {
		return extractTarGzBinary(binName, data)
	}
	if isZipArchive(lowerURL, data) {
		return extractZipBinary(binName, data)
	}
	return data, nil
}

func isGzipArchive(lowerURL string, data []byte) bool {
	return strings.HasSuffix(lowerURL, ".tar.gz") ||
		strings.HasSuffix(lowerURL, ".tgz") ||
		(len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b)
}

func isZipArchive(lowerURL string, data []byte) bool {
	return strings.HasSuffix(lowerURL, ".zip") ||
		(len(data) >= 4 && data[0] == 'P' && data[1] == 'K' && data[2] == 0x03 && data[3] == 0x04)
}

func extractTarGzBinary(binName string, data []byte) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("open gzip archive: %w", err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar archive: %w", err)
		}
		if hdr.Typeflag == tar.TypeReg && filepath.Base(hdr.Name) == binName {
			return io.ReadAll(tr)
		}
	}
	return nil, fmt.Errorf("binary %q not found inside tar.gz archive", binName)
}

func extractZipBinary(binName string, data []byte) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("open zip archive: %w", err)
	}
	for _, f := range zr.File {
		if !f.FileInfo().IsDir() && filepath.Base(f.Name) == binName {
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			defer func() { _ = rc.Close() }()
			return io.ReadAll(rc)
		}
	}
	return nil, fmt.Errorf("binary %q not found inside zip archive", binName)
}

// DefaultBootstrapManifest returns platform-aware pinned tool entries (overridable by org mirror).
func DefaultBootstrapManifest() []BootstrapTool {
	osName := runtime.GOOS
	arch := runtime.GOARCH
	return []BootstrapTool{
		{
			Name:   "gitleaks",
			URL:    fmt.Sprintf("https://github.com/gitleaks/gitleaks/releases/download/v8.24.2/gitleaks_8.24.2_%s_%s.tar.gz", osName, arch),
			SHA256: "", // Verified against pinned manifest when mirror/checksums provided
		},
	}
}

// CaptureRuleResult summarizes generated rule and eval fixture paths.
type CaptureRuleResult struct {
	OK           bool   `json:"ok"`
	PlatformRoot string `json:"platform_root"`
	RulePath     string `json:"rule_path"`
	TestPath     string `json:"test_path,omitempty"`
	EvalCaseDir  string `json:"eval_case_dir"`
}

// FindPlatformRoot locates the RTAM platform repository by walking up from startDir.
func FindPlatformRoot(startDir string) (string, error) {
	cur, err := filepath.Abs(startDir)
	if err != nil {
		return "", err
	}
	for {
		m1 := filepath.Join(cur, "policies", "incident-rules")
		m2 := filepath.Join(cur, "containers", "gate-runner", "rules", "opengrep")
		if isDir(m1) && isDir(m2) {
			return cur, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return "", errors.New("NOT_PLATFORM_REPO: Run inside the rtam platform repository or pass --platform-root <path-to-rtam-repo>")
}

// CaptureRule scaffolds a permanent deterministic rule and matching eval regression fixture inside the RTAM platform repo.
func CaptureRule(platformRoot, slug, ruleType, incidentID string) (*CaptureRuleResult, error) {
	root, err := FindPlatformRoot(platformRoot)
	if err != nil {
		return nil, err
	}
	cleanSlug := sanitizeSlug(slug)
	if ruleType != "opengrep" && ruleType != "rego" {
		return nil, fmt.Errorf("invalid --type %q (want opengrep or rego)", ruleType)
	}

	res := &CaptureRuleResult{
		OK:           true,
		PlatformRoot: root,
	}

	if ruleType == "opengrep" {
		rulePath := filepath.Join(root, "containers", "gate-runner", "rules", "opengrep", cleanSlug+".yaml")
		body := fmt.Sprintf("rules:\n  - id: rtam-incident-%s\n    languages: [generic]\n    severity: ERROR\n    message: %s\n    pattern-regex: \"REPLACE_WITH_DEFECT_REGEX\"\n",
			cleanSlug, strconv.Quote(fmt.Sprintf("Captured rule for %s (incident %s)", cleanSlug, incidentID)))
		if err := os.WriteFile(rulePath, []byte(body), 0o644); err != nil {
			return nil, err
		}
		res.RulePath = rulePath
	} else {
		rulePath := filepath.Join(root, "policies", "incident-rules", cleanSlug+".rego")
		testPath := filepath.Join(root, "policies", "incident-rules", cleanSlug+"_test.rego")
		ruleBody := fmt.Sprintf(`package main

import rego.v1

# Incident %s rule: %s
deny contains msg if {
	input.violation == true
	msg := %s
}
`, strings.ReplaceAll(incidentID, "\n", " "), cleanSlug, strconv.Quote(cleanSlug+" policy violation"))
		testBody := fmt.Sprintf(`package main

import rego.v1

test_%s_denies_violation if {
	msgs := deny with input as {"violation": true}
	count(msgs) == 1
}
`, strings.ReplaceAll(cleanSlug, "-", "_"))
		if err := os.WriteFile(rulePath, []byte(ruleBody), 0o644); err != nil {
			return nil, err
		}
		if err := os.WriteFile(testPath, []byte(testBody), 0o644); err != nil {
			return nil, err
		}
		res.RulePath = rulePath
		res.TestPath = testPath
	}

	evalDir := filepath.Join(root, "evals", "cases", "incident-"+cleanSlug)
	baseDir := filepath.Join(evalDir, "base")
	afterDir := filepath.Join(evalDir, "after")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(afterDir, 0o755); err != nil {
		return nil, err
	}
	expectedReason := "SUPPRESSION_TOKEN_DETECTED"
	if ruleType == "rego" {
		expectedReason = "OPA_POLICY_VIOLATION"
	}
	caseYAML := fmt.Sprintf("name: incident-%s\nstack: go\nkind: positive_defect\nexpected_tier: 1\nexpected_outcome: FAIL\nexpected_reason: %s\nincident_id: %s\n",
		cleanSlug, expectedReason, strconv.Quote(incidentID))
	if err := os.WriteFile(filepath.Join(evalDir, "case.yaml"), []byte(caseYAML), 0o644); err != nil {
		return nil, err
	}
	baseCfg := "schema_version: 1\nstack: go\nservice:\n  type: cli\n  exposed_surfaces: [none]\ntest_paths: [\"**/*_test.go\"]\n"
	if err := os.WriteFile(filepath.Join(baseDir, "rtam.yaml"), []byte(baseCfg), 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(afterDir, "incident_sample.go"), []byte("package sample\n\n// Replace with minimal regression sample matching captured rule.\nfunc Sample() {}\n"), 0o644); err != nil {
		return nil, err
	}
	res.EvalCaseDir = evalDir
	return res, nil
}

func isDir(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}
