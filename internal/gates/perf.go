package gates

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/rtam-dev/rtam/internal/config"
)

// BundleBudgetResult captures deterministic gzipped JS/CSS asset bundle checks.
type BundleBudgetResult struct {
	Status     string `json:"status"` // PASS | FAIL | SKIPPED
	BundleDir  string `json:"bundle_dir,omitempty"`
	TotalKB    int    `json:"total_kb,omitempty"`
	MaxKB      int    `json:"max_kb,omitempty"`
	AssetCount int    `json:"asset_count,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

var defaultBundleDirs = []string{
	"dist",
	"build",
	filepath.Join(".svelte-kit", "output", "client"),
	filepath.Join(".next", "static"),
	filepath.Join("frontend", "dist"),
	filepath.Join("frontend", "build"),
}

// CheckBundleSizeBudget measures gzipped JS/CSS asset size against cfg.Perf.MaxBundleKB.
func CheckBundleSizeBudget(serviceDir string, cfg *config.RepoConfig) (BundleBudgetResult, error) {
	if cfg == nil || cfg.Perf.MaxBundleKB <= 0 {
		return BundleBudgetResult{Status: "SKIPPED", Reason: "perf.max_bundle_kb not configured"}, nil
	}
	targetDir := resolveBundleDir(serviceDir, cfg.Perf.BundleDir)
	if targetDir == "" {
		return BundleBudgetResult{
			Status: "SKIPPED",
			MaxKB:  cfg.Perf.MaxBundleKB,
			Reason: "no built bundle directory found",
		}, nil
	}

	var totalGzipBytes int64
	assetCount := 0
	err := filepath.WalkDir(targetDir, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext != ".js" && ext != ".mjs" && ext != ".css" {
			return nil
		}
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		if _, gerr := gw.Write(raw); gerr != nil {
			_ = gw.Close()
			return gerr
		}
		if cerr := gw.Close(); cerr != nil {
			return cerr
		}
		totalGzipBytes += int64(buf.Len())
		assetCount++
		return nil
	})
	if err != nil {
		return BundleBudgetResult{Status: "FAIL", BundleDir: targetDir, MaxKB: cfg.Perf.MaxBundleKB}, err
	}
	totalKB := int((totalGzipBytes + 1023) / 1024)
	res := BundleBudgetResult{
		Status:     "PASS",
		BundleDir:  targetDir,
		TotalKB:    totalKB,
		MaxKB:      cfg.Perf.MaxBundleKB,
		AssetCount: assetCount,
	}
	if totalKB > cfg.Perf.MaxBundleKB {
		res.Status = "FAIL"
		res.Reason = fmt.Sprintf("gzipped bundle %d KB exceeds max_bundle_kb %d KB (%d assets in %s)", totalKB, cfg.Perf.MaxBundleKB, assetCount, targetDir)
		return res, fmt.Errorf("PERF_BUNDLE_BUDGET_EXCEEDED: %s", res.Reason)
	}
	return res, nil
}

func resolveBundleDir(serviceDir, configured string) string {
	if strings.TrimSpace(configured) != "" {
		cand := configured
		if !filepath.IsAbs(cand) {
			cand = filepath.Join(serviceDir, filepath.FromSlash(configured))
		}
		if info, err := os.Stat(cand); err == nil && info.IsDir() {
			return cand
		}
		return ""
	}
	for _, rel := range defaultBundleDirs {
		cand := filepath.Join(serviceDir, rel)
		if info, err := os.Stat(cand); err == nil && info.IsDir() {
			return cand
		}
	}
	return ""
}
