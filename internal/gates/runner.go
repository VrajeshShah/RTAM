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
	OK                 bool
	FailureCode        string
	FailedGate         string
	FailingFiles       []string
	Logs               string
	LockfileDigest     string
	ExecutedUnitTests  int
	GateResults        map[string]string
	VerificationHash   string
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
	defer os.RemoveAll(tmpDir)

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
	var cmd *exec.Cmd
	if resolved.Mode == ModeContainer {
		mountOpt := fmt.Sprintf("%s:/scan:ro%s", tmpDir, resolved.SELinuxSuffix)
		cmd = exec.CommandContext(ctx, resolved.ContainerRuntime, "run", "--rm", "-v", mountOpt, resolved.GateImage,
			"gitleaks", "dir", "/scan", "--no-banner")
	} else {
		cmd = exec.CommandContext(ctx, resolved.BinaryPath, "dir", tmpDir, "--no-banner")
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("SECRET_DETECTED: gitleaks failed:\n%s", out.String())
	}
	return nil
}

// VerifyManifestInvariance asserts M_expected == M_current and protected_inputs_manifest unchanged.
func VerifyManifestInvariance(
	ctx context.Context,
	git *state.GitClient,
	serviceRelDir, baseSHA string,
	allowedRepoGlobs, protectedPaths, excludedBuildDirs []string,
	expectedManifest, expectedProtectedDigest string,
) (*state.ManifestResult, error) {
	cur, err := state.BuildSourceManifest(ctx, git, serviceRelDir, baseSHA, allowedRepoGlobs, protectedPaths, excludedBuildDirs)
	if err != nil {
		return nil, err
	}
	if expectedManifest != "" && cur.CanonicalHash != expectedManifest {
		return nil, fmt.Errorf("SOURCE_MUTATED_MID_GATE: working tree changed during gate execution (want %s, got %s; redirect custom artifacts to $RTAM_REPORTS_DIR)", expectedManifest, cur.CanonicalHash)
	}
	curProt, err := state.BuildProtectedInputsManifest(git.RepoRoot, serviceRelDir, protectedPaths)
	if err != nil {
		return nil, err
	}
	if expectedProtectedDigest != "" && curProt != expectedProtectedDigest {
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
