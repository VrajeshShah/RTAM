package gates

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

// GateOutcome captures deterministic gate execution results and failure metadata.
type GateOutcome struct {
	OK                bool
	FailureCode       string
	FailedGate        string
	FailingFiles      []string
	Logs              string
	LockfileDigest    string
	ExecutedUnitTests int
	GateResults       map[string]string
	VerificationHash  string
}

// ExecuteHook allows Milestone 2a/2b plugins to wire stack/quality/mutation/DAST execution into Runner.
type GateHooks struct {
	RunSecretScan     func(ctx context.Context, dir string) error
	RunDependencyScan func(ctx context.Context, entries []state.ChangedEntry) (string, error)
	RunFastStackGates func(ctx context.Context, svcDir, reportsDir string, cfg *config.RepoConfig) (int, error)
	RunFullStackGates func(ctx context.Context, svcDir, reportsDir string, tier int, cfg *config.RepoConfig) (map[string]string, error)
}

// ComputeLockfileDigest computes a SHA-256 over all changed lockfiles relative to baseSHA.
// Returns ("", false, nil) if no lockfile changed.
func ComputeLockfileDigest(
	repoRoot, serviceRelDir string,
	entries []state.ChangedEntry,
	lockfileGlobs []string,
) (string, bool, error) {
	var matched []string
	for _, e := range entries {
		rel := e.Path
		if stripped, ok := config.StripServiceRelDir(e.Path, serviceRelDir); ok {
			rel = stripped
		}
		if config.MatchesAny(lockfileGlobs, rel) {
			matched = append(matched, e.Path)
		}
	}
	if len(matched) == 0 {
		return "", false, nil
	}
	sort.Strings(matched)
	h := sha256.New()
	for _, p := range matched {
		h.Write([]byte(p))
		h.Write([]byte{0})
		data, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(p)))
		if err != nil {
			h.Write([]byte("DELETED"))
		} else {
			h.Write(data)
		}
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)), true, nil
}

// RunScopedGitleaks stages changed/added allowed files into tmpDir, invokes gitleaks dir --no-git, and cleans up.
func RunScopedGitleaks(ctx context.Context, repoRoot, tmpDir, gateImage string, ciMode bool, entries []state.ChangedEntry) error {
	_ = os.RemoveAll(tmpDir)
	if err := os.MkdirAll(tmpDir, state.DirPerm); err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	copied := 0
	for _, e := range entries {
		if e.Status == "D" {
			continue
		}
		src := filepath.Join(repoRoot, filepath.FromSlash(e.Path))
		info, err := os.Lstat(src)
		if err != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		data, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		dst := filepath.Join(tmpDir, filepath.FromSlash(e.Path))
		if err := os.MkdirAll(filepath.Dir(dst), state.DirPerm); err != nil {
			return err
		}
		if err := os.WriteFile(dst, data, state.FilePerm); err != nil {
			return err
		}
		copied++
	}
	if copied == 0 {
		return nil
	}

	resolved, err := ResolveTool(ctx, ToolSpec{Name: "gitleaks"}, gateImage, ciMode)
	if err != nil {
		return err
	}
	return execGitleaksDir(ctx, resolved, tmpDir, false)
}

// RunWholeTreeGitleaks runs gitleaks dir across the entire target directory without mutating it.
func RunWholeTreeGitleaks(ctx context.Context, targetDir, gateImage string, ciMode bool) error {
	resolved, err := ResolveTool(ctx, ToolSpec{Name: "gitleaks"}, gateImage, ciMode)
	if err != nil {
		return err
	}
	return execGitleaksDir(ctx, resolved, targetDir, true)
}

func execGitleaksDir(ctx context.Context, resolved *ResolvedTool, hostDir string, redact bool) error {
	if resolved.Mode == ModeContainer {
		args := []string{"gitleaks", "dir", "/scan", "--no-banner"}
		if redact {
			args = append(args, "--redact")
		}
		cSpec := ContainerExecSpec{
			Tool: "gitleaks", Runtime: resolved.ContainerRuntime, Image: resolved.GateImage,
			Args: args, Mounts: []ContainerMount{{HostPath: hostDir, ContainerPath: "/scan", ReadOnly: true}},
			SELinuxSuffix: resolved.SELinuxSuffix,
		}
		res, err := ExecContainer(ctx, cSpec)
		if err != nil {
			if IsContainerInfraFailure(res) {
				return FormatContainerInfraError(cSpec, res, string(res.Combined()))
			}
			return classifyGitleaksError(string(res.Combined()))
		}
		return nil
	}
	args := []string{"dir", hostDir, "--no-banner"}
	if redact {
		args = append(args, "--redact")
	}
	cmd := exec.CommandContext(ctx, resolved.BinaryPath, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return classifyGitleaksError(out.String())
	}
	return nil
}

func classifyGitleaksError(raw string) error {
	low := strings.ToLower(raw)
	if strings.Contains(low, "failed to connect to the docker api") ||
		strings.Contains(low, "cannot connect to the docker daemon") ||
		strings.Contains(low, "cannot connect to podman") ||
		strings.Contains(low, "permission denied while trying to connect to the docker") {
		return fmt.Errorf("CONTAINER_RUNTIME_UNAVAILABLE: container runtime unreachable while running gitleaks:\n%s", raw)
	}
	return fmt.Errorf("SECRET_DETECTED: gitleaks failed:\n%s", raw)
}

// InvarianceReq specifies the baseline and expected digests for VerifyManifestInvariance.
type InvarianceReq struct {
	Git                     *state.GitClient
	ServiceRelDir           string
	BaseSHA                 string
	AllowedRepoGlobs        []string
	ProtectedPaths          []string
	ExcludedBuildDirs       []string
	ExpectedManifest        string
	ExpectedProtectedDigest string
}

// VerifyManifestInvariance asserts M_expected == M_current and protected_inputs_manifest unchanged.
func VerifyManifestInvariance(ctx context.Context, req InvarianceReq) (*state.ManifestResult, error) {
	cur, err := state.BuildSourceManifest(ctx, state.ManifestReq{
		Git:               req.Git,
		ServiceRelDir:     req.ServiceRelDir,
		BaseSHA:           req.BaseSHA,
		AllowedRepoGlobs:  req.AllowedRepoGlobs,
		ProtectedPaths:    req.ProtectedPaths,
		ExcludedBuildDirs: req.ExcludedBuildDirs,
	})
	if err != nil {
		return nil, err
	}
	if req.ExpectedManifest != "" && cur.CanonicalHash != req.ExpectedManifest {
		return nil, fmt.Errorf("SOURCE_MUTATED_MID_GATE: working tree changed during gate execution (want %s, got %s; redirect custom artifacts to $RTAM_REPORTS_DIR)", req.ExpectedManifest, cur.CanonicalHash)
	}
	curProt, err := state.BuildProtectedInputsManifest(req.Git.RepoRoot, req.ServiceRelDir, req.ProtectedPaths)
	if err != nil {
		return nil, err
	}
	if req.ExpectedProtectedDigest != "" && curProt != req.ExpectedProtectedDigest {
		return nil, errors.New("PROTECTED_INPUT_DRIFT: protected_paths content changed mid-run")
	}
	return cur, nil
}

// RunShellCommand executes a configured commands.* override with RTAM_REPORTS_DIR exported.
func RunShellCommand(ctx context.Context, workDir, reportsDir, baseSHA, command string) ([]byte, error) {
	if strings.TrimSpace(command) == "" {
		return nil, nil
	}
	cmd := exec.CommandContext(ctx, "sh", "-c", command)
	cmd.Dir = workDir
	cmd.Env = append(os.Environ(),
		"RTAM_REPORTS_DIR="+reportsDir,
		"BASE_SHA="+baseSHA,
	)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.Bytes(), err
}
