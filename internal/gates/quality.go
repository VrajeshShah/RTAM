package gates

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

var hunkHeaderRe = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@`)

// DiffCoverageResult summarizes differential line coverage over changed non-test lines.
type DiffCoverageResult struct {
	Status         string   `json:"status"`
	LinePercent    float64  `json:"line_percent"`
	CoveredLines   int      `json:"covered_lines"`
	CoverableLines int      `json:"coverable_lines"`
	BranchPercent  *float64 `json:"branch_percent,omitempty"`
	BranchNote     string   `json:"branch_note"`
	Note           string   `json:"note,omitempty"`
	UncoveredLines []string `json:"uncovered_lines,omitempty"`
	SkippedFiles   []string `json:"skipped_files,omitempty"`
	Warnings       []string `json:"warnings,omitempty"`
}

// DuplicationResult summarizes diff-scoped copy-paste detection.
type DuplicationResult struct {
	Status        string   `json:"status"`
	CloneCount    int      `json:"clone_count"`
	MaxCloneLines int      `json:"max_clone_lines"`
	DiffPercent   float64  `json:"diff_percent"`
	Violations    []string `json:"violations,omitempty"`
}

// LizardFunction holds parsed metrics for one function from `lizard -ENS --csv`.
type LizardFunction struct {
	NLOC       int
	CCN        int
	Tokens     int
	Params     int
	File       string
	Function   string
	StartLine  int
	EndLine    int
	Nesting    int
	HasNesting bool
}

// ComplexityResult summarizes structural complexity checks.
type ComplexityResult struct {
	Status     string   `json:"status"`
	Violations []string `json:"violations,omitempty"`
	Warnings   []string `json:"warnings,omitempty"`
}

// DeadCodeDiagnostic represents one unused-symbol finding.
type DeadCodeDiagnostic struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Symbol  string `json:"symbol,omitempty"`
	Message string `json:"message"`
}

// FileCoverage maps 1-based line numbers to covered (true/false) and optional branch hits.
type FileCoverage struct {
	Lines          map[int]bool
	BranchesHit    int
	BranchesTotal  int
	HasBranchStats bool
}

// ParseUnifiedDiffAddedLines returns 1-based added/modified line numbers per repo-relative path.
func ParseUnifiedDiffAddedLines(diffText string) map[string]map[int]bool {
	result := map[string]map[int]bool{}
	var curFile string
	for _, line := range strings.Split(diffText, "\n") {
		if strings.HasPrefix(line, "+++ ") {
			p := strings.TrimSpace(strings.TrimPrefix(line, "+++ "))
			if p == "/dev/null" {
				curFile = ""
				continue
			}
			p = strings.TrimPrefix(p, "b/")
			curFile = filepath.ToSlash(p)
			if _, ok := result[curFile]; !ok {
				result[curFile] = map[int]bool{}
			}
			continue
		}
		if curFile == "" || !strings.HasPrefix(line, "@@ ") {
			continue
		}
		m := hunkHeaderRe.FindStringSubmatch(line)
		if len(m) < 2 {
			continue
		}
		start := atoiDefault(m[1], 0)
		cnt := 1
		if len(m) >= 3 && m[2] != "" {
			cnt = atoiDefault(m[2], 1)
		}
		for i := 0; i < cnt; i++ {
			result[curFile][start+i] = true
		}
	}
	return result
}

// CollectUntrackedLines reads non-deleted untracked files to populate added line maps.
func CollectUntrackedLines(repoRoot string, entries []state.ChangedEntry, into map[string]map[int]bool) {
	for _, e := range entries {
		if e.Status != "U" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(e.Path)))
		if err != nil {
			continue
		}
		lines := strings.Split(string(data), "\n")
		m := map[int]bool{}
		for i, l := range lines {
			if strings.TrimSpace(l) != "" {
				m[i+1] = true
			}
		}
		into[e.Path] = m
	}
}

// ParseGoCoverProfile parses `go test -coverprofile` output.
func ParseGoCoverProfile(data []byte) (map[string]*FileCoverage, error) {
	res := map[string]*FileCoverage{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "mode:") {
			continue
		}
		// format: path/file.go:startLine.col,endLine.col numStmt count
		colon := strings.LastIndexByte(line, ':')
		if colon < 0 {
			continue
		}
		filePath := filepath.ToSlash(line[:colon])
		rest := strings.Fields(line[colon+1:])
		if len(rest) < 3 {
			continue
		}
		rng := strings.Split(rest[0], ",")
		if len(rng) != 2 {
			continue
		}
		startLine := parseLinePrefix(rng[0])
		endLine := parseLinePrefix(rng[1])
		count, err := strconv.Atoi(rest[2])
		if err != nil {
			continue
		}
		fc := ensureFileCov(res, filePath)
		for ln := startLine; ln <= endLine; ln++ {
			if prev, exists := fc.Lines[ln]; !exists || count > 0 {
				fc.Lines[ln] = prev || count > 0
			}
		}
	}
	return res, sc.Err()
}

type coberturaClass struct {
	Filename string `xml:"filename,attr"`
	Lines    []struct {
		Number            int    `xml:"number,attr"`
		Hits              int    `xml:"hits,attr"`
		Branch            string `xml:"branch,attr"`
		ConditionCoverage string `xml:"condition-coverage,attr"`
	} `xml:"lines>line"`
}

// ParseCoberturaXML parses Python `pytest --cov` or .NET XPlat Cobertura XML coverage reports.
func ParseCoberturaXML(data []byte) (map[string]*FileCoverage, error) {
	var doc struct {
		Packages []struct {
			Classes []coberturaClass `xml:"classes>class"`
		} `xml:"packages>package"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse cobertura xml: %w", err)
	}
	res := map[string]*FileCoverage{}
	for _, pkg := range doc.Packages {
		for _, cls := range pkg.Classes {
			addCoberturaClass(res, cls)
		}
	}
	return res, nil
}

// ParseLCOV parses LCOV coverage reports (emitted by `bun test --coverage-reporter=lcov`, Vitest, Jest, etc.).
func ParseLCOV(data []byte) (map[string]*FileCoverage, error) {
	res := map[string]*FileCoverage{}
	var cur *FileCoverage
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		switch {
		case strings.HasPrefix(line, "SF:"):
			path := filepath.ToSlash(strings.TrimSpace(strings.TrimPrefix(line, "SF:")))
			if path != "" {
				cur = ensureFileCov(res, path)
			}
		case line == "end_of_record":
			cur = nil
		case cur == nil:
			continue
		case strings.HasPrefix(line, "DA:"):
			addLCOVLine(cur, strings.TrimPrefix(line, "DA:"))
		case strings.HasPrefix(line, "BRDA:"):
			addLCOVBranch(cur, strings.TrimPrefix(line, "BRDA:"))
		}
	}
	return res, nil
}

func addLCOVLine(fc *FileCoverage, payload string) {
	parts := strings.Split(payload, ",")
	if len(parts) < 2 {
		return
	}
	ln, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
	hits, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err1 != nil || err2 != nil || ln <= 0 {
		return
	}
	fc.Lines[ln] = fc.Lines[ln] || hits > 0
}

func addLCOVBranch(fc *FileCoverage, payload string) {
	parts := strings.Split(payload, ",")
	if len(parts) < 4 {
		return
	}
	fc.HasBranchStats = true
	fc.BranchesTotal++
	taken := strings.TrimSpace(parts[3])
	if taken == "-" || taken == "" {
		return
	}
	if n, err := strconv.Atoi(taken); err == nil && n > 0 {
		fc.BranchesHit++
	}
}

func addCoberturaClass(res map[string]*FileCoverage, cls coberturaClass) {
	fc := ensureFileCov(res, filepath.ToSlash(cls.Filename))
	for _, ln := range cls.Lines {
		fc.Lines[ln.Number] = fc.Lines[ln.Number] || ln.Hits > 0
		if ln.Branch != "true" {
			continue
		}
		if hit, tot, ok := parseConditionRatio(ln.ConditionCoverage); ok {
			fc.HasBranchStats = true
			fc.BranchesHit += hit
			fc.BranchesTotal += tot
		}
	}
}

// ParseJaCoCoXML parses Java JaCoCo XML coverage reports.
func ParseJaCoCoXML(data []byte) (map[string]*FileCoverage, error) {
	var doc struct {
		Packages []struct {
			Name        string `xml:"name,attr"`
			SourceFiles []struct {
				Name  string `xml:"name,attr"`
				Lines []struct {
					Nr int `xml:"nr,attr"`
					Mi int `xml:"mi,attr"`
					Ci int `xml:"ci,attr"`
					Mb int `xml:"mb,attr"`
					Cb int `xml:"cb,attr"`
				} `xml:"line"`
			} `xml:"sourcefile"`
		} `xml:"package"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse jacoco xml: %w", err)
	}
	res := map[string]*FileCoverage{}
	for _, pkg := range doc.Packages {
		for _, sf := range pkg.SourceFiles {
			rel := sf.Name
			if pkg.Name != "" {
				rel = pkg.Name + "/" + sf.Name
			}
			fc := ensureFileCov(res, filepath.ToSlash(rel))
			for _, ln := range sf.Lines {
				fc.Lines[ln.Nr] = ln.Ci > 0
				if ln.Mb+ln.Cb > 0 {
					fc.HasBranchStats = true
					fc.BranchesHit += ln.Cb
					fc.BranchesTotal += ln.Mb + ln.Cb
				}
			}
		}
	}
	return res, nil
}

// DiffCoverageInput bundles inputs for EvaluateDiffCoverage.
type DiffCoverageInput struct {
	Stack          string
	RepoRoot       string
	ServiceRelDir  string
	Config         *config.RepoConfig
	Entries        []state.ChangedEntry
	DiffLines      map[string]map[int]bool
	CoverageByFile map[string]*FileCoverage
	HasReport      bool
}

type coverageAccum struct {
	covered      int
	coverable    int
	bHit         int
	bTot         int
	hasBranch    bool
	uncovered    []string
	skippedFiles []string
}

type instrumentedScope struct {
	roots      map[string]bool
	dirs       []string
	hasGoMod   bool
	failClosed bool
}

// EvaluateDiffCoverage computes differential line coverage strictly across changed non-test source lines.
func EvaluateDiffCoverage(in DiffCoverageInput) (*DiffCoverageResult, error) {
	nonTestCodeFiles := ChangedNonTestCodeFiles(in.Stack, in.ServiceRelDir, in.Config.TestPaths, in.Entries)
	if len(nonTestCodeFiles) == 0 {
		return zeroLineSafePass(in.Stack), nil
	}
	if !in.HasReport {
		return nil, errors.New("COVERAGE_REPORT_MISSING: unit run did not emit coverage report (add coverage flags, set commands.coverage_report_path, or set quality.diff_coverage.enabled: false)")
	}
	scope := collectInstrumentedScope(in)
	if !scope.failClosed && len(scope.roots) == 0 {
		return nil, errors.New("COVERAGE_REPORT_EMPTY: coverage report contains 0 instrumented files (check test runner coverage config, commands.coverage_report_path, or set quality.diff_coverage.enabled: false)")
	}
	var acc coverageAccum
	for _, repoRel := range nonTestCodeFiles {
		scoreFileDiffCoverage(&acc, repoRel, in, scope)
	}
	var warnings []string
	if len(acc.skippedFiles) > 0 {
		sort.Strings(acc.skippedFiles)
		warnings = []string{formatSkippedFilesWarning(acc.skippedFiles, in.ServiceRelDir)}
	}
	if acc.coverable == 0 {
		res := zeroLineSafePass(in.Stack)
		if len(acc.skippedFiles) > 0 {
			res.Note = fmt.Sprintf("0 coverable lines in instrumented scope (%d file(s) skipped outside coverage report)", len(acc.skippedFiles))
			res.SkippedFiles = acc.skippedFiles
			res.Warnings = warnings
		}
		return res, nil
	}
	pct := (float64(acc.covered) / float64(acc.coverable)) * 100.0
	var branchPct *float64
	if acc.hasBranch && acc.bTot > 0 {
		v := (float64(acc.bHit) / float64(acc.bTot)) * 100.0
		branchPct = &v
	}
	status := "PASS"
	if pct < in.Config.Quality.DiffCoverage.MinLinePercent {
		status = "FAIL"
	}
	return &DiffCoverageResult{
		Status:         status,
		LinePercent:    pct,
		CoveredLines:   acc.covered,
		CoverableLines: acc.coverable,
		BranchPercent:  branchPct,
		BranchNote:     branchNoteForStack(in.Stack, branchPct),
		UncoveredLines: acc.uncovered,
		SkippedFiles:   acc.skippedFiles,
		Warnings:       warnings,
	}, nil
}

func zeroLineSafePass(stack string) *DiffCoverageResult {
	return &DiffCoverageResult{
		Status:      "PASS",
		LinePercent: 100,
		BranchNote:  branchNoteForStack(stack, nil),
		Note:        "0 coverable non-test lines",
	}
}

func canonicalizeRepoRoots(repoRoot string) []string {
	if strings.TrimSpace(repoRoot) == "" {
		return nil
	}
	cleaned := filepath.Clean(repoRoot)
	roots := []string{strings.TrimSuffix(filepath.ToSlash(cleaned), "/")}
	if resolved, err := filepath.EvalSymlinks(cleaned); err == nil {
		rs := strings.TrimSuffix(filepath.ToSlash(filepath.Clean(resolved)), "/")
		if rs != "" && rs != roots[0] {
			roots = append(roots, rs)
		}
	}
	return roots
}

func stripAbsoluteRepoRoot(raw string, repoRoots []string) (string, bool) {
	candidates := []string{filepath.ToSlash(filepath.Clean(raw))}
	if resolved, err := filepath.EvalSymlinks(filepath.Clean(raw)); err == nil {
		rs := filepath.ToSlash(filepath.Clean(resolved))
		if rs != candidates[0] {
			candidates = append(candidates, rs)
		}
	}
	for _, cand := range candidates {
		for _, root := range repoRoots {
			if root != "" && strings.HasPrefix(cand, root+"/") {
				return strings.TrimPrefix(cand, root+"/"), true
			}
		}
	}
	return "", false
}

type goModuleInfo struct {
	path     string
	fromRoot bool
}

func readGoModulePath(repoRoot, serviceRelDir string) goModuleInfo {
	if strings.TrimSpace(repoRoot) == "" {
		return goModuleInfo{}
	}
	if serviceRelDir != "" && serviceRelDir != "." {
		svcMod := filepath.Join(repoRoot, filepath.FromSlash(serviceRelDir), "go.mod")
		if data, err := os.ReadFile(svcMod); err == nil {
			if mod := parseGoModuleDirective(string(data)); mod != "" {
				return goModuleInfo{path: mod, fromRoot: false}
			}
		}
	}
	if data, err := os.ReadFile(filepath.Join(repoRoot, "go.mod")); err == nil {
		if mod := parseGoModuleDirective(string(data)); mod != "" {
			return goModuleInfo{path: mod, fromRoot: true}
		}
	}
	return goModuleInfo{}
}

func stripUnquotedGoComment(s string) string {
	inQuote := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inQuote = false
			}
			continue
		}
		if c == '"' {
			inQuote = true
			continue
		}
		if c == '/' && i+1 < len(s) && s[i+1] == '/' {
			return s[:i]
		}
	}
	return s
}

func parseGoModuleDirective(goMod string) string {
	for _, line := range strings.Split(goMod, "\n") {
		trim := strings.TrimSpace(stripUnquotedGoComment(line))
		fields := strings.Fields(trim)
		if len(fields) < 2 || fields[0] != "module" {
			continue
		}
		mod := fields[1]
		if uq, err := strconv.Unquote(mod); err == nil {
			mod = uq
		}
		return strings.TrimSuffix(mod, "/")
	}
	return ""
}

func collapseSlashesAndDots(s string) string {
	var parts []string
	for _, seg := range strings.Split(s, "/") {
		if seg == "" || seg == "." {
			continue
		}
		parts = append(parts, seg)
	}
	return strings.Join(parts, "/")
}

func stripGoModulePrefix(norm string, goMod goModuleInfo) (string, bool) {
	if goMod.path != "" && strings.HasPrefix(norm, goMod.path+"/") {
		return strings.TrimPrefix(norm, goMod.path+"/"), true
	}
	return norm, false
}

func isForeignGoModuleKey(norm string, goMod goModuleInfo) bool {
	if goMod.path == "" {
		return false
	}
	idx := strings.IndexByte(norm, '/')
	return idx > 0 && strings.ContainsRune(norm[:idx], '.')
}

func isEscapedRel(norm string) bool {
	return norm == ".." || strings.HasPrefix(norm, "../")
}

func containsDotDotSegment(norm string) bool {
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func stripServiceOrDrop(norm, serviceRelDir string, repoRootRel bool) string {
	if serviceRelDir == "" || serviceRelDir == "." {
		return norm
	}
	if stripped, ok := config.StripServiceRelDir(norm, serviceRelDir); ok {
		return stripped
	}
	if repoRootRel {
		return ""
	}
	return norm
}

func normalizeCoverageKey(raw string, repoRoots []string, serviceRelDir string, goMod goModuleInfo) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	norm := filepath.ToSlash(raw)
	repoRootRel := false
	if filepath.IsAbs(raw) || strings.HasPrefix(norm, "/") {
		stripped, ok := stripAbsoluteRepoRoot(raw, repoRoots)
		if !ok {
			return "", true
		}
		norm = stripped
		repoRootRel = true
	}
	// Collapse "//" and "." (preserving "..") before stripping Go module prefix so module-prefixed traversals fail closed.
	norm = collapseSlashesAndDots(norm)
	norm, matchedMod := stripGoModulePrefix(norm, goMod)
	if matchedMod {
		repoRootRel = repoRootRel || goMod.fromRoot
	} else if !repoRootRel && isForeignGoModuleKey(norm, goMod) {
		if containsDotDotSegment(norm) {
			return "", true
		}
		return "", false
	}
	norm = path.Clean(norm)
	if isEscapedRel(norm) {
		return "", true
	}
	norm = path.Clean(stripServiceOrDrop(norm, serviceRelDir, repoRootRel))
	if norm == "." || norm == "" || strings.HasPrefix(norm, "/") || isEscapedRel(norm) {
		return "", false
	}
	return norm, false
}

func topPathSegment(p string) string {
	p = path.Clean(filepath.ToSlash(p))
	p = strings.TrimPrefix(p, "./")
	if idx := strings.IndexByte(p, '/'); idx >= 0 {
		return p[:idx]
	}
	return "."
}

func collectInstrumentedScope(in DiffCoverageInput) instrumentedScope {
	repoRoots := canonicalizeRepoRoots(in.RepoRoot)
	var goMod goModuleInfo
	if in.Stack == "go" {
		goMod = readGoModulePath(in.RepoRoot, in.ServiceRelDir)
	}
	scope := instrumentedScope{roots: map[string]bool{}, hasGoMod: goMod.path != ""}
	seenDirs := map[string]bool{}
	for rawKey := range in.CoverageByFile {
		norm, failClosed := normalizeCoverageKey(rawKey, repoRoots, in.ServiceRelDir, goMod)
		if failClosed {
			scope.failClosed = true
			continue
		}
		if norm == "" {
			continue
		}
		if top := topPathSegment(norm); top != "" {
			scope.roots[top] = true
		}
		if in.Stack == "go" && !scope.hasGoMod {
			if d := path.Dir(norm); d != "." && !seenDirs[d] {
				seenDirs[d] = true
				scope.dirs = append(scope.dirs, d)
			}
		}
	}
	return scope
}

func isInInstrumentedScope(repoRel string, in DiffCoverageInput, scope instrumentedScope) bool {
	stripped, ok := config.StripServiceRelDir(repoRel, in.ServiceRelDir)
	if !ok {
		return false
	}
	if scope.failClosed {
		return true
	}
	top := topPathSegment(stripped)
	if scope.roots[top] {
		return true
	}
	if in.Stack == "go" && !scope.hasGoMod && top != "." {
		for _, d := range scope.dirs {
			if d == top || strings.Contains("/"+d+"/", "/"+top+"/") {
				return true
			}
		}
	}
	return false
}

func sanitizeDirLabel(label string) string {
	for _, r := range label {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			return strconv.Quote(label)
		}
	}
	return label
}

func formatSkippedFilesWarning(skipped []string, serviceRelDir string) string {
	dirSet := map[string]bool{}
	for _, f := range skipped {
		label := topPathSegment(f)
		if serviceRelDir != "" && serviceRelDir != "." {
			if stripped, ok := config.StripServiceRelDir(f, serviceRelDir); ok {
				label = path.Join(serviceRelDir, topPathSegment(stripped))
			}
		}
		dirSet[sanitizeDirLabel(label)] = true
	}
	dirs := make([]string, 0, len(dirSet))
	for d := range dirSet {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	return fmt.Sprintf("diff_coverage skipped %d file(s) in uninstrumented directories not present in coverage report: %s", len(skipped), strings.Join(dirs, ", "))
}

func scoreFileDiffCoverage(acc *coverageAccum, repoRel string, in DiffCoverageInput, scope instrumentedScope) {
	added := in.DiffLines[repoRel]
	if len(added) == 0 {
		return
	}
	fc := matchFileCoverage(repoRel, in.ServiceRelDir, in.CoverageByFile)
	if fc == nil {
		if !isInInstrumentedScope(repoRel, in, scope) {
			acc.skippedFiles = append(acc.skippedFiles, repoRel)
			return
		}
		// If a non-test file inside an instrumented root is absent from coverage reports (e.g., never imported by any test),
		// count its added lines as uncovered so brand-new untested files cannot silently pass at 100%.
		acc.coverable += len(added)
		return
	}
	if fc.HasBranchStats {
		acc.hasBranch = true
		acc.bHit += fc.BranchesHit
		acc.bTot += fc.BranchesTotal
	}
	for ln := range added {
		cov, isExecutable := fc.Lines[ln]
		if !isExecutable {
			continue
		}
		acc.coverable++
		if cov {
			acc.covered++
		} else {
			acc.uncovered = append(acc.uncovered, fmt.Sprintf("%s:%d", repoRel, ln))
		}
	}
}

// ChangedNonTestCodeFiles returns modified/added non-test source files matching the stack language.
func ChangedNonTestCodeFiles(stack, serviceRelDir string, testPaths []string, entries []state.ChangedEntry) []string {
	var out []string
	for _, e := range entries {
		if e.Status == "D" {
			continue
		}
		rel := e.Path
		if stripped, ok := config.StripServiceRelDir(e.Path, serviceRelDir); ok {
			rel = stripped
		}
		if config.MatchesAny(testPaths, rel) || !isStackCodeFile(stack, rel) {
			continue
		}
		out = append(out, e.Path)
	}
	return out
}

// ParseJSCPDReport evaluates `jscpd` JSON output strictly on clones touching changed non-test files.
func ParseJSCPDReport(
	reportJSON []byte,
	modifiedNonTestFiles map[string]bool,
	maxCloneLines int,
	maxDiffPercent float64,
	totalChangedNonTestLines int,
) (*DuplicationResult, error) {
	var doc struct {
		Duplicates []struct {
			Lines     int `json:"lines"`
			FirstFile struct {
				Name  string `json:"name"`
				Start int    `json:"start"`
			} `json:"firstFile"`
			SecondFile struct {
				Name  string `json:"name"`
				Start int    `json:"start"`
			} `json:"secondFile"`
		} `json:"duplicates"`
	}
	if err := json.Unmarshal(reportJSON, &doc); err != nil {
		return nil, fmt.Errorf("parse jscpd json: %w", err)
	}

	res := &DuplicationResult{Status: "PASS"}
	dupLines := 0
	for _, d := range doc.Duplicates {
		f1 := filepath.ToSlash(d.FirstFile.Name)
		f2 := filepath.ToSlash(d.SecondFile.Name)
		if !matchesModifiedSet(f1, modifiedNonTestFiles) && !matchesModifiedSet(f2, modifiedNonTestFiles) {
			continue
		}
		res.CloneCount++
		dupLines += d.Lines
		if d.Lines > res.MaxCloneLines {
			res.MaxCloneLines = d.Lines
		}
		if d.Lines > maxCloneLines {
			res.Status = "FAIL"
			res.Violations = append(res.Violations, fmt.Sprintf("clone %s:%d <-> %s:%d (%d lines > max %d)", f1, d.FirstFile.Start, f2, d.SecondFile.Start, d.Lines, maxCloneLines))
		}
	}
	if totalChangedNonTestLines > 0 {
		res.DiffPercent = (float64(dupLines) / float64(totalChangedNonTestLines)) * 100.0
		if res.DiffPercent > maxDiffPercent {
			res.Status = "FAIL"
			res.Violations = append(res.Violations, fmt.Sprintf("diff duplication %.1f%% > max %.1f%%", res.DiffPercent, maxDiffPercent))
		}
	}
	return res, nil
}

// ParseLizardCSV parses `lizard -ENS --csv` output cleanly, tolerating missing/blank nesting values.
func ParseLizardCSV(csvData []byte) ([]LizardFunction, error) {
	r := csv.NewReader(bytes.NewReader(csvData))
	r.FieldsPerRecord = -1
	var funcs []LizardFunction
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parse lizard csv: %w", err)
		}
		if len(rec) < 11 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(rec[0]), "NLOC") {
			continue
		}
		nloc, err1 := strconv.Atoi(strings.TrimSpace(rec[0]))
		ccn, err2 := strconv.Atoi(strings.TrimSpace(rec[1]))
		toks := atoiDefault(strings.TrimSpace(rec[2]), 0)
		params, err3 := strconv.Atoi(strings.TrimSpace(rec[3]))
		start := atoiDefault(strings.TrimSpace(rec[9]), 0)
		end := atoiDefault(strings.TrimSpace(rec[10]), 0)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		fn := LizardFunction{
			NLOC:      nloc,
			CCN:       ccn,
			Tokens:    toks,
			Params:    params,
			File:      filepath.ToSlash(strings.TrimSpace(rec[6])),
			Function:  strings.TrimSpace(rec[7]),
			StartLine: start,
			EndLine:   end,
		}
		if len(rec) >= 12 {
			if nd, err := strconv.Atoi(strings.TrimSpace(rec[11])); err == nil {
				fn.Nesting = nd
				fn.HasNesting = true
			}
		}
		funcs = append(funcs, fn)
	}
	return funcs, nil
}

// EvaluateComplexity enforces ceilings with Legacy Non-Regression matched by (file, function_name).
// Renamed functions do not match baseFuncs and are evaluated as new functions under full ceilings.
func EvaluateComplexity(
	baseFuncs []LizardFunction,
	curFuncs []LizardFunction,
	addedLinesByFile map[string]map[int]bool,
	cfg config.ComplexityConfig,
) *ComplexityResult {
	baseMap, baseOverload := indexBaseFunctions(baseFuncs)
	res := &ComplexityResult{Status: "PASS"}
	missingNestingWarned := false

	for _, cf := range curFuncs {
		if !functionTouched(cf, addedLinesByFile) {
			continue
		}
		if !cf.HasNesting && !missingNestingWarned {
			res.Warnings = append(res.Warnings, "lizard -ENS nesting column missing/blank for one or more constructs; skipped nesting check for those constructs")
			missingNestingWarned = true
		}
		if bf, ok := lookupBaseFunction(cf, baseMap, baseOverload); ok && isOversizedLegacy(bf, cfg) {
			res.Violations = append(res.Violations, checkLegacyRegression(bf, cf)...)
			continue
		}
		res.Violations = append(res.Violations, checkFunctionCeilings(cf, cfg)...)
	}
	if len(res.Violations) > 0 {
		res.Status = "FAIL"
	}
	return res
}

func indexBaseFunctions(baseFuncs []LizardFunction) (map[string]LizardFunction, map[string]LizardFunction) {
	baseMap := map[string]LizardFunction{}
	baseOverload := map[string]LizardFunction{}
	for _, bf := range baseFuncs {
		baseMap[bf.File+"::"+bf.Function] = bf
		baseOverload[fmt.Sprintf("%s::%s/%d", bf.File, bf.Function, bf.Params)] = bf
	}
	return baseMap, baseOverload
}

func lookupBaseFunction(cf LizardFunction, baseMap, baseOverload map[string]LizardFunction) (LizardFunction, bool) {
	if bf, ok := baseOverload[fmt.Sprintf("%s::%s/%d", cf.File, cf.Function, cf.Params)]; ok {
		return bf, true
	}
	bf, ok := baseMap[cf.File+"::"+cf.Function]
	return bf, ok
}

func isOversizedLegacy(bf LizardFunction, cfg config.ComplexityConfig) bool {
	return bf.CCN > cfg.MaxCCN ||
		bf.NLOC > cfg.MaxFunctionNLOC ||
		bf.Params > cfg.MaxParameters ||
		(bf.HasNesting && bf.Nesting > cfg.MaxNestingDepth)
}

func checkLegacyRegression(bf, cf LizardFunction) []string {
	var out []string
	if cf.CCN > bf.CCN {
		out = append(out, fmt.Sprintf("%s:%d %s: legacy CCN regressed (%d -> %d)", cf.File, cf.StartLine, cf.Function, bf.CCN, cf.CCN))
	}
	if cf.NLOC > bf.NLOC {
		out = append(out, fmt.Sprintf("%s:%d %s: legacy NLOC regressed (%d -> %d)", cf.File, cf.StartLine, cf.Function, bf.NLOC, cf.NLOC))
	}
	if cf.Params > bf.Params {
		out = append(out, fmt.Sprintf("%s:%d %s: legacy parameters regressed (%d -> %d)", cf.File, cf.StartLine, cf.Function, bf.Params, cf.Params))
	}
	if cf.HasNesting && bf.HasNesting && cf.Nesting > bf.Nesting {
		out = append(out, fmt.Sprintf("%s:%d %s: legacy nesting depth regressed (%d -> %d)", cf.File, cf.StartLine, cf.Function, bf.Nesting, cf.Nesting))
	}
	return out
}

func checkFunctionCeilings(cf LizardFunction, cfg config.ComplexityConfig) []string {
	var out []string
	if cf.CCN > cfg.MaxCCN {
		out = append(out, fmt.Sprintf("%s:%d %s: CCN %d > max %d", cf.File, cf.StartLine, cf.Function, cf.CCN, cfg.MaxCCN))
	}
	if cf.HasNesting && cf.Nesting > cfg.MaxNestingDepth {
		out = append(out, fmt.Sprintf("%s:%d %s: nesting depth %d > max %d", cf.File, cf.StartLine, cf.Function, cf.Nesting, cfg.MaxNestingDepth))
	}
	if cf.NLOC > cfg.MaxFunctionNLOC {
		out = append(out, fmt.Sprintf("%s:%d %s: NLOC %d > max %d", cf.File, cf.StartLine, cf.Function, cf.NLOC, cfg.MaxFunctionNLOC))
	}
	if cf.Params > cfg.MaxParameters {
		out = append(out, fmt.Sprintf("%s:%d %s: parameters %d > max %d", cf.File, cf.StartLine, cf.Function, cf.Params, cfg.MaxParameters))
	}
	return out
}

func functionTouched(fn LizardFunction, diffLines map[string]map[int]bool) bool {
	if len(diffLines) == 0 {
		return true
	}
	lines := matchDiffLines(fn.File, diffLines)
	if lines == nil {
		return false
	}
	for ln := range lines {
		if ln >= fn.StartLine && ln <= fn.EndLine {
			return true
		}
	}
	return false
}

func matchDiffLines(filePath string, diffLines map[string]map[int]bool) map[int]bool {
	if m, ok := diffLines[filePath]; ok {
		return m
	}
	for k, m := range diffLines {
		if strings.HasSuffix(k, "/"+filePath) || strings.HasSuffix(filePath, "/"+k) {
			return m
		}
	}
	return nil
}

func matchesModifiedSet(filePath string, modified map[string]bool) bool {
	if modified[filePath] {
		return true
	}
	for k := range modified {
		if strings.HasSuffix(filePath, "/"+k) || strings.HasSuffix(k, "/"+filePath) {
			return true
		}
	}
	return false
}

func matchFileCoverage(repoRel, serviceRelDir string, cov map[string]*FileCoverage) *FileCoverage {
	if fc, ok := cov[repoRel]; ok {
		return fc
	}
	if stripped, ok := config.StripServiceRelDir(repoRel, serviceRelDir); ok {
		if fc, ok := cov[stripped]; ok {
			return fc
		}
	}
	for k, fc := range cov {
		if strings.HasSuffix(k, "/"+repoRel) || strings.HasSuffix(repoRel, "/"+k) {
			return fc
		}
	}
	return nil
}

func ensureFileCov(m map[string]*FileCoverage, path string) *FileCoverage {
	if fc, ok := m[path]; ok {
		return fc
	}
	fc := &FileCoverage{Lines: map[int]bool{}}
	m[path] = fc
	return fc
}

func parseLinePrefix(s string) int {
	dot := strings.IndexByte(s, '.')
	if dot >= 0 {
		s = s[:dot]
	}
	return atoiDefault(s, 0)
}

func atoiDefault(s string, def int) int {
	v, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return v
}

func parseConditionRatio(cond string) (int, int, bool) {
	// e.g. "50% (1/2)"
	open := strings.IndexByte(cond, '(')
	slash := strings.IndexByte(cond, '/')
	close := strings.IndexByte(cond, ')')
	if open < 0 || slash <= open || close <= slash {
		return 0, 0, false
	}
	hit, err1 := strconv.Atoi(strings.TrimSpace(cond[open+1 : slash]))
	tot, err2 := strconv.Atoi(strings.TrimSpace(cond[slash+1 : close]))
	if err1 != nil || err2 != nil || tot <= 0 {
		return 0, 0, false
	}
	return hit, tot, true
}

func branchNoteForStack(stack string, branchPct *float64) string {
	if stack == "go" {
		return "N/A (statement-only)"
	}
	if branchPct == nil {
		return "N/A"
	}
	return fmt.Sprintf("%.1f%%", *branchPct)
}

func isStackCodeFile(stack, rel string) bool {
	ext := strings.ToLower(filepath.Ext(rel))
	switch stack {
	case "go":
		return ext == ".go"
	case "python":
		return ext == ".py"
	case "dotnet":
		return ext == ".cs"
	case "java":
		return ext == ".java"
	case "typescript":
		switch ext {
		case ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".svelte":
			return true
		default:
			return false
		}
	default:
		return false
	}
}
