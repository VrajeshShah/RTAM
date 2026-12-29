package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/rtam-dev/rtam/internal/gates"
	gateRuntime "github.com/rtam-dev/rtam/internal/gates/runtime"
)

// DefaultReleaseBaseURL points to the public GitHub Releases endpoint used by `rtam upgrade`.
const DefaultReleaseBaseURL = "https://github.com/VrajeshShah/RTAM/releases"

// UpgradeOptions configures `rtam upgrade`.
type UpgradeOptions struct {
	Version        string
	BaseURL        string
	Force          bool
	DryRun         bool
	SkipSkills     bool
	SkipImage      bool
	SyncSkillsOnly bool
	ExePath        string
	CurrentVersion string
}

// UpgradeResult captures the outcome of `rtam upgrade`.
type UpgradeResult struct {
	OK              bool     `json:"ok"`
	Status          string   `json:"status"` // UPGRADED | UP_TO_DATE | DRY_RUN | SKILLS_SYNCED
	PreviousVersion string   `json:"previous_version"`
	TargetVersion   string   `json:"target_version,omitempty"`
	AssetName       string   `json:"asset_name,omitempty"`
	BinaryPath      string   `json:"binary_path,omitempty"`
	SHA256          string   `json:"sha256,omitempty"`
	UpdatedSkills   []string `json:"updated_skills,omitempty"`
	UpdatedImages   []string `json:"updated_images,omitempty"`
	Notes           []string `json:"notes,omitempty"`
}

// SyncInstalledSkills refreshes (and recreates if missing) all recorded user-level RTAM skill directories.
// When ~/.rtam/install.json does not exist yet, it auto-detects installed AI harness directories.
func SyncInstalledSkills(exePath string) ([]string, string, error) {
	if exePath != "" {
		_ = os.Remove(exePath + ".old")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, "", err
	}
	st, stErr := LoadInstallState()
	if stErr != nil {
		st = &InstallState{SchemaVersion: 1}
	}
	targets := st.SkillTargets
	if len(targets) == 0 {
		targets = DetectExistingUserSkillTargets()
	}
	if len(targets) == 0 {
		return nil, "warning: no user-level AI skill targets recorded or detected; run `rtam setup` once to install skills", nil
	}
	var updated []string
	for _, t := range targets {
		dir, ok := userSkillPaths(t, home)
		if !ok {
			continue
		}
		if ierr := InstallEmbeddedSkill(dir); ierr != nil {
			return updated, "", fmt.Errorf("sync skill %s: %w", dir, ierr)
		}
		updated = append(updated, dir)
	}
	if hash, herr := EmbeddedSkillHash(); herr == nil {
		st.SkillHash = hash
	}
	st.RTAMVersion = strings.TrimPrefix(RTAMVersion, "v")
	st.SkillTargets = targets
	_ = SaveInstallState(st)
	return updated, "", nil
}

// PerformUpgrade downloads and verifies a release binary, atomically swaps the executable,
// delegates skill refresh to the new binary, and optionally pulls the matching gate-runner image.
func PerformUpgrade(ctx context.Context, opts UpgradeOptions) (*UpgradeResult, error) {
	exePath, curVer := resolveUpgradeHost(opts)
	if opts.SyncSkillsOnly {
		updated, note, err := SyncInstalledSkills(exePath)
		if err != nil {
			return nil, err
		}
		res := &UpgradeResult{
			OK: true, Status: "SKILLS_SYNCED", PreviousVersion: curVer,
			TargetVersion: curVer, BinaryPath: exePath, UpdatedSkills: updated,
		}
		if note != "" {
			res.Notes = append(res.Notes, note)
		}
		return res, nil
	}
	baseURL := strings.TrimRight(opts.BaseURL, "/")
	if baseURL == "" {
		baseURL = DefaultReleaseBaseURL
	}
	tag, err := resolveTargetTag(ctx, baseURL, opts.Version)
	if err != nil {
		return nil, err
	}
	ver := strings.TrimPrefix(tag, "v")
	if !opts.Force && !opts.DryRun && ver == strings.TrimPrefix(curVer, "v") {
		var synced []string
		var note string
		if !opts.SkipSkills {
			synced, note, err = SyncInstalledSkills(exePath)
			if err != nil {
				return nil, err
			}
		}
		res := &UpgradeResult{
			OK: true, Status: "UP_TO_DATE", PreviousVersion: curVer,
			TargetVersion: ver, BinaryPath: exePath, UpdatedSkills: synced,
		}
		if note != "" {
			res.Notes = append(res.Notes, note)
		}
		return res, nil
	}
	return executeBinaryUpgrade(ctx, opts, upgradeTarget{
		BaseURL: baseURL, Tag: tag, Ver: ver, CurVer: curVer, ExePath: exePath,
	})
}

type upgradeTarget struct {
	BaseURL string
	Tag     string
	Ver     string
	CurVer  string
	ExePath string
}

func resolveUpgradeHost(opts UpgradeOptions) (string, string) {
	curVer := strings.TrimSpace(opts.CurrentVersion)
	if curVer == "" {
		curVer = RTAMVersion
	}
	exePath := opts.ExePath
	if exePath == "" {
		if p, err := os.Executable(); err == nil {
			exePath = p
		}
	}
	return exePath, curVer
}

func executeBinaryUpgrade(ctx context.Context, opts UpgradeOptions, tgt upgradeTarget) (*UpgradeResult, error) {
	assetName := releaseAssetName(runtime.GOOS, runtime.GOARCH)
	dlBase := tgt.BaseURL + "/download/" + tgt.Tag
	checksumRaw, err := httpGetBytes(ctx, dlBase+"/checksums.txt")
	if err != nil {
		return nil, fmt.Errorf("download checksums.txt: %w", err)
	}
	wantSHA, err := ParseChecksumForAsset(string(checksumRaw), assetName)
	if err != nil {
		return nil, err
	}
	res := &UpgradeResult{
		OK: true, PreviousVersion: tgt.CurVer, TargetVersion: tgt.Ver,
		AssetName: assetName, BinaryPath: tgt.ExePath, SHA256: wantSHA,
	}
	if opts.DryRun {
		res.Status = "DRY_RUN"
		return res, nil
	}
	binData, err := httpGetBytes(ctx, dlBase+"/"+assetName)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", assetName, err)
	}
	if err := verifyBytesSHA256(assetName, binData, wantSHA); err != nil {
		return nil, err
	}
	if err := installBinaryAtomic(tgt.ExePath, binData); err != nil {
		return nil, err
	}
	res.Status = "UPGRADED"
	finalizePostUpgradeSteps(ctx, opts, tgt.ExePath, tgt.Ver, res)
	return res, nil
}

func finalizePostUpgradeSteps(ctx context.Context, opts UpgradeOptions, exePath, ver string, res *UpgradeResult) {
	if !opts.SkipSkills {
		synced, note := runNewBinarySkillSync(ctx, exePath)
		res.UpdatedSkills = synced
		if note != "" {
			res.Notes = append(res.Notes, note)
		}
	}
	if !opts.SkipImage {
		imgs, notes := pullImagesIfCached(ctx, ver)
		res.UpdatedImages = imgs
		res.Notes = append(res.Notes, notes...)
	}
}

func releaseAssetName(goos, goarch string) string {
	ext := ""
	if goos == "windows" {
		ext = ".exe"
	}
	return fmt.Sprintf("rtam_%s_%s%s", goos, goarch, ext)
}

func resolveTargetTag(ctx context.Context, baseURL, requested string) (string, error) {
	reqTag := strings.TrimSpace(requested)
	if reqTag != "" {
		if !strings.HasPrefix(reqTag, "v") {
			reqTag = "v" + reqTag
		}
		return reqTag, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/latest", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "rtam-upgrade/"+RTAMVersion)
	client := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("resolve latest release: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	loc := resp.Header.Get("Location")
	if loc != "" {
		if idx := strings.LastIndex(loc, "/"); idx >= 0 && idx+1 < len(loc) {
			return strings.TrimSpace(loc[idx+1:]), nil
		}
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if rerr == nil {
			if tag := strings.TrimSpace(string(body)); tag != "" && !strings.ContainsAny(tag, " <\t\n") {
				return tag, nil
			}
		}
	}
	return "", fmt.Errorf("UPGRADE_VERSION_RESOLVE_FAILED: HTTP %d from %s/latest", resp.StatusCode, baseURL)
}

func httpGetBytes(ctx context.Context, targetURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "rtam-upgrade/"+RTAMVersion)
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("GET %s returned HTTP %d", targetURL, resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

// ParseChecksumForAsset extracts the expected 64-char hex SHA-256 for assetName from checksums.txt.
func ParseChecksumForAsset(body, assetName string) (string, error) {
	for _, line := range strings.Split(body, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		if name == assetName {
			if len(fields[0]) != 64 {
				return "", fmt.Errorf("UPGRADE_CHECKSUM_INVALID: invalid sha256 length for %s", assetName)
			}
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", fmt.Errorf("UPGRADE_CHECKSUM_MISSING: asset %q not found in checksums.txt", assetName)
}

func verifyBytesSHA256(assetName string, data []byte, wantHex string) error {
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if !strings.EqualFold(got, wantHex) {
		return fmt.Errorf("UPGRADE_SHA256_MISMATCH (%s): got %s, want %s", assetName, got, wantHex)
	}
	return nil
}

func installBinaryAtomic(exePath string, data []byte) error {
	if strings.TrimSpace(exePath) == "" {
		return errors.New("cannot resolve current executable path")
	}
	dir := filepath.Dir(exePath)
	tmp, err := os.CreateTemp(dir, ".rtam-upgrade-*")
	if err != nil {
		return fmt.Errorf("write %s (re-run with elevated permissions if needed): %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	oldPath := ""
	if runtime.GOOS == "windows" {
		oldPath = exePath + ".old"
		_ = os.Remove(oldPath)
		if err := os.Rename(exePath, oldPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("stage running executable: %w", err)
		}
	}
	if err := os.Rename(tmpPath, exePath); err != nil {
		if oldPath != "" {
			_ = os.Rename(oldPath, exePath)
		}
		return fmt.Errorf("replace %s (re-run with elevated permissions if needed): %w", exePath, err)
	}
	cleanupTmp = false
	return nil
}

func runNewBinarySkillSync(ctx context.Context, exePath string) ([]string, string) {
	cmd := exec.CommandContext(ctx, exePath, "upgrade", "--sync-skills-only", "--json")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Sprintf("new binary skill sync returned %v (run `rtam upgrade --sync-skills-only`): %s", err, strings.TrimSpace(string(out)))
	}
	var parsed UpgradeResult
	if jerr := json.Unmarshal(out, &parsed); jerr == nil {
		note := ""
		if len(parsed.Notes) > 0 {
			note = strings.Join(parsed.Notes, "; ")
		}
		return parsed.UpdatedSkills, note
	}
	return nil, "warning: could not parse skill sync output (run `rtam upgrade --sync-skills-only`)"
}

func pullImagesIfCached(ctx context.Context, ver string) ([]string, []string) {
	env, err := gateRuntime.DetectContainerEnv(ctx)
	if err != nil {
		return nil, nil
	}
	var updated, notes []string
	for _, role := range gates.AllImageRoles {
		repo := gates.ImageRepoForRole(role)
		qCmd := exec.CommandContext(ctx, env.Binary, "images", "-q", repo)
		qCmd.Env = env.SubprocessEnv()
		if qOut, qerr := qCmd.Output(); qerr != nil || strings.TrimSpace(string(qOut)) == "" {
			continue
		}
		target := repo + ":" + ver
		pCmd := exec.CommandContext(ctx, env.Binary, "pull", target)
		pCmd.Env = env.SubprocessEnv()
		if pOut, perr := pCmd.CombinedOutput(); perr != nil {
			notes = append(notes, fmt.Sprintf("warning: failed to pull %s: %v (%s)", target, perr, strings.TrimSpace(string(pOut))))
			continue
		}
		updated = append(updated, target)
	}
	return updated, notes
}
