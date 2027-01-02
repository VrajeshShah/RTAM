package gates

import (
	"bytes"
	"context"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// BlastRadiusHit captures direct callers for one removed/renamed/changed exported symbol.
type BlastRadiusHit struct {
	Symbol      string   `json:"symbol"`
	TotalCount  int      `json:"total_count"`
	SampleLines []string `json:"sample_lines"`
}

const maxBlastRadiusSamples = 10

var reChangedExportedSym = regexp.MustCompile(`^-\s*(?:func\s+(?:\([^)]*\)\s*)?|export\s+(?:async\s+)?(?:function|class|const)\s+|def\s+)([A-Z][A-Za-z0-9_]{3,}|[a-z][A-Za-z0-9_]{4,})\b`)

// ExtractChangedExportedSymbols returns deleted or signature-modified symbol names from a unified diff.
// Short generic names (<4 chars) are skipped to prevent noisy grep blowups.
func ExtractChangedExportedSymbols(diff string) []string {
	ignore := map[string]bool{"main": true, "init": true, "setup": true, "close": true, "write": true, "build": true, "error": true}
	seen := map[string]bool{}
	for _, line := range strings.Split(diff, "\n") {
		if strings.HasPrefix(line, "---") || !strings.HasPrefix(line, "-") {
			continue
		}
		m := reChangedExportedSym.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		sym := m[1]
		if ignore[strings.ToLower(sym)] {
			continue
		}
		seen[sym] = true
	}
	var out []string
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// FindBlastRadiusCallers searches repoRoot with `git grep -n -w` for each symbol,
// capping returned sample locations at maxBlastRadiusSamples to protect context size.
func FindBlastRadiusCallers(ctx context.Context, repoRoot string, symbols []string) []BlastRadiusHit {
	var hits []BlastRadiusHit
	for _, sym := range symbols {
		cmd := exec.CommandContext(ctx, "git", "-C", repoRoot, "grep", "-n", "-w", "--", sym)
		out, err := cmd.Output()
		if err != nil && len(out) == 0 {
			continue
		}
		lines := splitNonEmptyTrimmed(out)
		if len(lines) == 0 {
			continue
		}
		sample := lines
		if len(sample) > maxBlastRadiusSamples {
			sample = sample[:maxBlastRadiusSamples]
		}
		hits = append(hits, BlastRadiusHit{
			Symbol:      sym,
			TotalCount:  len(lines),
			SampleLines: normalizeSamplePaths(sample),
		})
	}
	return hits
}

// FindAllBlastRadiusCallerFiles returns every unique file referencing any symbol using one batched
// `git grep -l -F -z -e ... --` call so trust-boundary detection is untruncated, literal, and unquoted.
func FindAllBlastRadiusCallerFiles(ctx context.Context, repoRoot string, symbols []string) []string {
	args := []string{"-C", repoRoot, "grep", "-l", "-F", "-w", "-z"}
	count := 0
	for _, sym := range symbols {
		s := strings.TrimSpace(sym)
		if s == "" {
			continue
		}
		args = append(args, "-e", s)
		count++
	}
	if count == 0 {
		return nil
	}
	args = append(args, "--")
	outBytes, err := exec.CommandContext(ctx, "git", args...).Output()
	if err != nil && len(outBytes) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, raw := range bytes.Split(outBytes, []byte{0}) {
		if len(raw) == 0 {
			continue
		}
		norm := filepath.ToSlash(string(raw))
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	sort.Strings(out)
	return out
}

func splitNonEmptyTrimmed(raw []byte) []string {
	var out []string
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if s := strings.TrimSpace(string(line)); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func normalizeSamplePaths(lines []string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = filepath.ToSlash(l)
	}
	return out
}
