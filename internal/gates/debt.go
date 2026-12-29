package gates

import (
	"bufio"
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// DebtItem captures one read-only TODO / FIXME / HACK marker discovered in source code.
type DebtItem struct {
	Path   string `json:"path"`
	Line   int    `json:"line"`
	Marker string `json:"marker"`
	Text   string `json:"text"`
}

var (
	reDebtMarker = regexp.MustCompile(`^\s*(?://|/\*+|\*+|#|--)\s*(TODO|FIXME|HACK)\b[:\s-]*(.*)`)
	debtCodeExts = map[string]bool{".go": true, ".ts": true, ".tsx": true, ".js": true, ".jsx": true, ".py": true, ".java": true, ".cs": true, ".svelte": true, ".vue": true, ".sql": true}
	debtSkipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, "dist": true, "build": true, ".next": true, ".svelte-kit": true, "bin": true, "obj": true, "target": true}
)

// ScanDebt performs a fast read-only scan for TODO, FIXME, and HACK markers.
// It provides visibility only — never a bypass or deferral escape hatch.
func ScanDebt(repoRoot string) []DebtItem {
	var items []DebtItem
	_ = filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if debtSkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !debtCodeExts[strings.ToLower(filepath.Ext(path))] || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, rerr := filepath.Rel(repoRoot, path)
		if rerr != nil {
			return nil
		}
		items = append(items, scanFileDebt(path, filepath.ToSlash(rel))...)
		return nil
	})
	return items
}

func scanFileDebt(absPath, relPath string) []DebtItem {
	raw, err := os.ReadFile(absPath)
	if err != nil || bytes.IndexByte(raw, 0) >= 0 {
		return nil
	}
	var out []DebtItem
	sc := bufio.NewScanner(bytes.NewReader(raw))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		if m := reDebtMarker.FindStringSubmatch(line); m != nil {
			out = append(out, DebtItem{
				Path:   relPath,
				Line:   lineNo,
				Marker: m[1],
				Text:   strings.TrimSpace(m[2]),
			})
		}
	}
	return out
}
