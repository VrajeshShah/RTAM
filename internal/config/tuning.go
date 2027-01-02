package config

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	MaxTuningScannerTimeoutSec  = 900
	MaxTuningStartupTimeoutSec  = 180
	MinTuningMutationTimeoutSec = 300
	MaxTuningMutationTimeoutSec = 1500
	MaxTuningFileBytes          = 16 * 1024
)

var allowedTuningMemoryMB = map[string]int{
	"512m": 512,
	"1g":   1024,
	"2g":   2048,
	"3g":   3072,
	"4g":   4096,
}

// LocalTuning stores bounded, non-weakening operational headroom under
// ~/.rtam/projects/<project_id>/config/tuning.yaml. It is always ignored in --ci mode.
type LocalTuning struct {
	DASTScannerTimeoutSeconds      int    `yaml:"dast_scanner_timeout_seconds,omitempty" json:"dast_scanner_timeout_seconds,omitempty"`
	DASTStartupTimeoutSeconds      int    `yaml:"dast_startup_timeout_seconds,omitempty" json:"dast_startup_timeout_seconds,omitempty"`
	DASTScannerMemory              string `yaml:"dast_scanner_memory,omitempty" json:"dast_scanner_memory,omitempty"`
	MutationCampaignTimeoutSeconds int    `yaml:"mutation_campaign_timeout_seconds,omitempty" json:"mutation_campaign_timeout_seconds,omitempty"`
}

// LocalTuningPath returns ~/.rtam/projects/<project_id>/config/tuning.yaml.
func LocalTuningPath(ctx context.Context, repoRoot string) (string, error) {
	_, projDir, err := ProjectDir(ctx, repoRoot)
	if err != nil {
		return "", err
	}
	return filepath.Join(projDir, "config", "tuning.yaml"), nil
}

// ValidateLocalTuning enforces strict operational bounds so tuning can never weaken checks.
func ValidateLocalTuning(t LocalTuning) error {
	if t.DASTScannerTimeoutSeconds != 0 && (t.DASTScannerTimeoutSeconds < 60 || t.DASTScannerTimeoutSeconds > MaxTuningScannerTimeoutSec) {
		return fmt.Errorf("dast_scanner_timeout_seconds must be in [60, %d] (got %d)", MaxTuningScannerTimeoutSec, t.DASTScannerTimeoutSeconds)
	}
	if t.DASTStartupTimeoutSeconds != 0 && (t.DASTStartupTimeoutSeconds < 10 || t.DASTStartupTimeoutSeconds > MaxTuningStartupTimeoutSec) {
		return fmt.Errorf("dast_startup_timeout_seconds must be in [10, %d] (got %d)", MaxTuningStartupTimeoutSec, t.DASTStartupTimeoutSeconds)
	}
	if mem := strings.ToLower(strings.TrimSpace(t.DASTScannerMemory)); mem != "" {
		if _, ok := allowedTuningMemoryMB[mem]; !ok {
			return fmt.Errorf("dast_scanner_memory %q must be one of 512m, 1g, 2g, 3g, 4g", t.DASTScannerMemory)
		}
	}
	if t.MutationCampaignTimeoutSeconds != 0 && (t.MutationCampaignTimeoutSeconds < MinTuningMutationTimeoutSec || t.MutationCampaignTimeoutSeconds > MaxTuningMutationTimeoutSec) {
		return fmt.Errorf("mutation_campaign_timeout_seconds must be in [%d, %d] (got %d)", MinTuningMutationTimeoutSec, MaxTuningMutationTimeoutSec, t.MutationCampaignTimeoutSeconds)
	}
	return nil
}

// LoadLocalTuning reads and validates tuning.yaml (returns empty struct if missing).
func LoadLocalTuning(ctx context.Context, repoRoot string) (LocalTuning, string, error) {
	path, err := LocalTuningPath(ctx, repoRoot)
	if err != nil {
		return LocalTuning{}, "", err
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return LocalTuning{}, path, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return LocalTuning{}, path, errors.New("tuning.yaml must be a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return LocalTuning{}, path, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, MaxTuningFileBytes))
	if err != nil {
		return LocalTuning{}, path, err
	}
	var t LocalTuning
	if err := yaml.Unmarshal(raw, &t); err != nil {
		return LocalTuning{}, path, fmt.Errorf("parse tuning.yaml: %w", err)
	}
	t.DASTScannerMemory = strings.ToLower(strings.TrimSpace(t.DASTScannerMemory))
	if err := ValidateLocalTuning(t); err != nil {
		return LocalTuning{}, path, err
	}
	return t, path, nil
}

// SaveLocalTuning validates and atomically persists tuning.yaml with 0600 permissions.
func SaveLocalTuning(ctx context.Context, repoRoot string, t LocalTuning) (string, error) {
	t.DASTScannerMemory = strings.ToLower(strings.TrimSpace(t.DASTScannerMemory))
	if err := ValidateLocalTuning(t); err != nil {
		return "", err
	}
	path, err := LocalTuningPath(ctx, repoRoot)
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	data, err := yaml.Marshal(t)
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, "tuning-*.yaml.tmp")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return path, nil
}

// ApplyLocalTuning raises cfg operational limits from tuning.yaml when ciMode is false.
// It never lowers any limit below rtam.yaml and returns the list of applied adjustments.
func ApplyLocalTuning(ctx context.Context, cfg *RepoConfig, repoRoot string, ciMode bool) []string {
	if ciMode || cfg == nil || strings.TrimSpace(repoRoot) == "" {
		return nil
	}
	t, _, err := LoadLocalTuning(ctx, repoRoot)
	if err != nil {
		return nil
	}
	var applied []string
	if t.DASTScannerTimeoutSeconds > cfg.DAST.ScannerTimeoutSeconds {
		cfg.DAST.ScannerTimeoutSeconds = t.DASTScannerTimeoutSeconds
		applied = append(applied, fmt.Sprintf("dast.scanner_timeout_seconds=%d", t.DASTScannerTimeoutSeconds))
	}
	if t.DASTStartupTimeoutSeconds > cfg.DAST.StartupTimeoutSeconds {
		cfg.DAST.StartupTimeoutSeconds = t.DASTStartupTimeoutSeconds
		applied = append(applied, fmt.Sprintf("dast.startup_timeout_seconds=%d", t.DASTStartupTimeoutSeconds))
	}
	if t.MutationCampaignTimeoutSeconds > cfg.Mutation.CampaignTimeoutSeconds {
		cfg.Mutation.CampaignTimeoutSeconds = t.MutationCampaignTimeoutSeconds
		applied = append(applied, fmt.Sprintf("mutation.campaign_timeout_seconds=%d", t.MutationCampaignTimeoutSeconds))
	}
	if mem := strings.ToLower(strings.TrimSpace(t.DASTScannerMemory)); mem != "" {
		wantMB, ok := allowedTuningMemoryMB[mem]
		curRaw := strings.TrimSpace(cfg.DAST.ScannerMemory)
		curMB := parseMemoryMB(curRaw)
		// Never overwrite an unparseable non-empty repo value, and never drop below ZAP's 2g safe floor when unset.
		floorMB := curMB
		if curRaw == "" {
			floorMB = 2048
		}
		if ok && (curRaw == "" || curMB > 0) && wantMB > floorMB {
			cfg.DAST.ScannerMemory = mem
			applied = append(applied, "dast.scanner_memory="+mem)
		}
	}
	return applied
}

func parseMemoryMB(raw string) int {
	s := strings.ToLower(strings.TrimSpace(raw))
	if mb, ok := allowedTuningMemoryMB[s]; ok {
		return mb
	}
	mult := 0
	switch {
	case strings.HasSuffix(s, "gb"):
		mult, s = 1024, strings.TrimSuffix(s, "gb")
	case strings.HasSuffix(s, "g"):
		mult, s = 1024, strings.TrimSuffix(s, "g")
	case strings.HasSuffix(s, "mb"):
		mult, s = 1, strings.TrimSuffix(s, "mb")
	case strings.HasSuffix(s, "m"):
		mult, s = 1, strings.TrimSuffix(s, "m")
	default:
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n <= 0 || n > 1024*1024 {
		return 0
	}
	return n * mult
}

func nextBoundedTimeout(cfgVal, curVal, maxVal int) (int, bool) {
	base := 300
	if cfgVal > base {
		base = cfgVal
	}
	if curVal > base {
		base = curVal
	}
	next := base + 300
	if next > maxVal {
		next = maxVal
	}
	return next, next > base
}

// AutoBumpTimeout raises a local tuning.yaml timeout by one bounded step (+300s) for clean
// timeouts ("dast" or "mutation") without ever exceeding hard caps or modifying rtam.yaml.
func AutoBumpTimeout(ctx context.Context, repoRoot, kind string, cfg *RepoConfig) (string, bool) {
	if strings.TrimSpace(repoRoot) == "" {
		return "", false
	}
	cur, _, err := LoadLocalTuning(ctx, repoRoot)
	if err != nil {
		return "", false
	}
	cfgDAST, cfgMut := 0, 0
	if cfg != nil {
		cfgDAST = cfg.DAST.ScannerTimeoutSeconds
		cfgMut = cfg.Mutation.CampaignTimeoutSeconds
	}
	var label string
	switch kind {
	case "dast":
		next, ok := nextBoundedTimeout(cfgDAST, cur.DASTScannerTimeoutSeconds, MaxTuningScannerTimeoutSec)
		if !ok {
			return "", false
		}
		cur.DASTScannerTimeoutSeconds = next
		label = fmt.Sprintf("dast.scanner_timeout_seconds=%d", next)
	case "mutation":
		next, ok := nextBoundedTimeout(cfgMut, cur.MutationCampaignTimeoutSeconds, MaxTuningMutationTimeoutSec)
		if !ok {
			return "", false
		}
		cur.MutationCampaignTimeoutSeconds = next
		label = fmt.Sprintf("mutation.campaign_timeout_seconds=%d", next)
	default:
		return "", false
	}
	if _, err := SaveLocalTuning(ctx, repoRoot, cur); err != nil {
		return "", false
	}
	return label, true
}

// FormatCITuningReminder returns a one-line reminder in --ci when local tuning.yaml exists.
func FormatCITuningReminder(ctx context.Context, repoRoot string) string {
	t, _, err := LoadLocalTuning(ctx, repoRoot)
	if err != nil {
		return ""
	}
	var items []string
	if t.DASTScannerTimeoutSeconds > 0 {
		items = append(items, fmt.Sprintf("dast.scanner_timeout_seconds=%d", t.DASTScannerTimeoutSeconds))
	}
	if t.DASTStartupTimeoutSeconds > 0 {
		items = append(items, fmt.Sprintf("dast.startup_timeout_seconds=%d", t.DASTStartupTimeoutSeconds))
	}
	if t.DASTScannerMemory != "" {
		items = append(items, "dast.scanner_memory="+t.DASTScannerMemory)
	}
	if t.MutationCampaignTimeoutSeconds > 0 {
		items = append(items, fmt.Sprintf("mutation.campaign_timeout_seconds=%d", t.MutationCampaignTimeoutSeconds))
	}
	if len(items) == 0 {
		return ""
	}
	return fmt.Sprintf("Local tuning.yaml ignored in --ci (%s); commit desired values to rtam.yaml if CI needs them.", strings.Join(items, ", "))
}
