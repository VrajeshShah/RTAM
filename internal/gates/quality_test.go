package gates

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

func TestDiffCoverageParsersAndZeroLineSafePass(t *testing.T) {
	enabled := true
	cfg := &config.RepoConfig{
		Stack:     "go",
		TestPaths: []string{"**/*_test.go"},
		Quality: config.QualityConfig{
			DiffCoverage: config.DiffCoverageConfig{Enabled: &enabled, MinLinePercent: 80},
		},
	}

	res0, err := EvaluateDiffCoverage(DiffCoverageInput{
		Stack: "go", ServiceRelDir: ".", Config: cfg,
		Entries: []state.ChangedEntry{{Path: "README.md", Status: "M"}},
	})
	if err != nil || res0.Status != "PASS" || res0.Note != "0 coverable non-test lines" {
		t.Fatalf("expected 0-line safe pass, got %+v %v", res0, err)
	}

	_, err = EvaluateDiffCoverage(DiffCoverageInput{
		Stack: "go", ServiceRelDir: ".", Config: cfg,
		Entries:   []state.ChangedEntry{{Path: "pkg/calc.go", Status: "M"}},
		DiffLines: map[string]map[int]bool{"pkg/calc.go": {10: true}},
	})
	if err == nil || !strings.Contains(err.Error(), "COVERAGE_REPORT_MISSING") {
		t.Fatalf("expected COVERAGE_REPORT_MISSING, got %v", err)
	}

	assertGoDiffCoverage(t, cfg)
	assertPythonAndJavaCoverage(t, cfg)
}

func assertGoDiffCoverage(t *testing.T, cfg *config.RepoConfig) {
	t.Helper()
	prof := "mode: set\nexample.com/app/pkg/calc.go:10.1,12.2 2 1\nexample.com/app/pkg/calc.go:13.1,13.10 1 0\n"
	covMap, err := ParseGoCoverProfile([]byte(prof))
	if err != nil {
		t.Fatal(err)
	}
	resGo, err := EvaluateDiffCoverage(DiffCoverageInput{
		Stack: "go", ServiceRelDir: ".", Config: cfg,
		Entries:        []state.ChangedEntry{{Path: "pkg/calc.go", Status: "M"}},
		DiffLines:      map[string]map[int]bool{"pkg/calc.go": {10: true, 11: true, 12: true, 13: true}},
		CoverageByFile: covMap, HasReport: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if resGo.Status != "FAIL" || resGo.BranchNote != "N/A (statement-only)" {
		t.Fatalf("expected FAIL 75%% with statement-only branch note, got %+v", resGo)
	}
}

func assertPythonAndJavaCoverage(t *testing.T, cfg *config.RepoConfig) {
	t.Helper()
	cobXML := `<coverage><packages><package><classes><class filename="app/service.py"><lines><line number="5" hits="1" branch="true" condition-coverage="100% (2/2)"/><line number="6" hits="1" branch="false"/></lines></class></classes></package></packages></coverage>`
	cobCov, err := ParseCoberturaXML([]byte(cobXML))
	if err != nil {
		t.Fatal(err)
	}
	cfgPy := *cfg
	cfgPy.Stack = "python"
	resPy, err := EvaluateDiffCoverage(DiffCoverageInput{
		Stack: "python", ServiceRelDir: ".", Config: &cfgPy,
		Entries:        []state.ChangedEntry{{Path: "app/service.py", Status: "M"}},
		DiffLines:      map[string]map[int]bool{"app/service.py": {5: true, 6: true}},
		CoverageByFile: cobCov, HasReport: true,
	})
	if err != nil || resPy.Status != "PASS" || resPy.BranchPercent == nil || *resPy.BranchPercent != 100 {
		t.Fatalf("expected Python PASS with 100%% branch, got %+v %v", resPy, err)
	}

	jacXML := `<report><package name="com/acme"><sourcefile name="Svc.java"><line nr="10" mi="0" ci="3" mb="0" cb="2"/></sourcefile></package></report>`
	jacCov, err := ParseJaCoCoXML([]byte(jacXML))
	if err != nil {
		t.Fatal(err)
	}
	if !jacCov["com/acme/Svc.java"].Lines[10] || jacCov["com/acme/Svc.java"].BranchesHit != 2 {
		t.Fatalf("unexpected JaCoCo parse: %+v", jacCov["com/acme/Svc.java"])
	}
}

func TestLizardLegacyNonRegressionRenameAndJSCPD(t *testing.T) {
	baseCSV := "NLOC,CCN,token,PARAM,length,location,file,function,long_name,start,end,nesting\n" +
		"90,18,400,4,95,legacy@1-95@svc.go,svc.go,legacy,legacy(),1,95,5\n"
	curCSV := "NLOC,CCN,token,PARAM,length,location,file,function,long_name,start,end,nesting\n" +
		"90,18,400,4,95,legacy@1-95@svc.go,svc.go,legacy,legacy(),1,95,5\n" +
		"90,18,400,4,95,renamed@100-195@svc.go,svc.go,renamed,renamed(),100,195,\n"

	baseFuncs, err := ParseLizardCSV([]byte(baseCSV))
	if err != nil {
		t.Fatal(err)
	}
	curFuncs, err := ParseLizardCSV([]byte(curCSV))
	if err != nil {
		t.Fatal(err)
	}

	// Touching legacy without increasing metrics passes, while renamed oversized function fails full ceilings!
	added := map[string]map[int]bool{"svc.go": {10: true, 110: true}}
	compRes := EvaluateComplexity(baseFuncs, curFuncs, added, config.ComplexityConfig{
		MaxCCN: 15, MaxNestingDepth: 4, MaxFunctionNLOC: 80, MaxParameters: 6,
	})
	if compRes.Status != "FAIL" || len(compRes.Violations) != 2 {
		t.Fatalf("expected renamed function to fail CCN and NLOC while legacy passes, got %+v", compRes)
	}
	if len(compRes.Warnings) == 0 {
		t.Fatal("expected warning for blank nesting column on renamed construct")
	}

	// JSCPD diff-scoped duplication check.
	jscpdJSON := `{"duplicates":[{"lines":30,"firstFile":{"name":"svc.go","start":1},"secondFile":{"name":"other.go","start":10}}]}`
	dupRes, err := ParseJSCPDReport([]byte(jscpdJSON), map[string]bool{"svc.go": true}, 25, 5, 100)
	if err != nil || dupRes.Status != "FAIL" {
		t.Fatalf("expected JSCPD failure on 30-line clone, got %+v %v", dupRes, err)
	}

	// Legacy regression across all 4 metrics + ceiling checks + suffix matchers.
	baseLegacy := LizardFunction{File: "svc.go", Function: "Old", StartLine: 1, EndLine: 100, CCN: 20, NLOC: 90, Params: 7, Nesting: 5, HasNesting: true}
	regLegacy := LizardFunction{File: "svc.go", Function: "Old", StartLine: 1, EndLine: 120, CCN: 22, NLOC: 95, Params: 8, Nesting: 6, HasNesting: true}
	if reg := checkLegacyRegression(baseLegacy, regLegacy); len(reg) != 4 {
		t.Fatalf("expected 4 legacy regressions, got %v", reg)
	}
	if ceil := checkFunctionCeilings(regLegacy, config.ComplexityConfig{MaxCCN: 15, MaxNestingDepth: 4, MaxFunctionNLOC: 80, MaxParameters: 6}); len(ceil) != 4 {
		t.Fatalf("expected 4 ceiling violations, got %v", ceil)
	}
	if matchDiffLines("a/svc.go", map[string]map[int]bool{"svc.go": {1: true}}) == nil {
		t.Fatal("expected suffix matchDiffLines hit")
	}
	if !matchesModifiedSet("a/svc.go", map[string]bool{"svc.go": true}) {
		t.Fatal("expected suffix matchesModifiedSet hit")
	}

	// Cover invalid Cobertura/JaCoCo/JSCPD/Lizard inputs + 0-coverable-line safe pass + COVERAGE_REPORT_MISSING.
	if _, err := ParseCoberturaXML([]byte(`<bad`)); err == nil {
		t.Fatal("expected Cobertura parse error")
	}
	if _, err := ParseJaCoCoXML([]byte(`<bad`)); err == nil {
		t.Fatal("expected JaCoCo parse error")
	}
	if _, err := ParseJSCPDReport([]byte(`{bad`), nil, 25, 5, 10); err == nil {
		t.Fatal("expected JSCPD parse error")
	}
	if _, err := ParseLizardCSV([]byte("NLOC,CCN,tok,par,len,loc,file,fn,long,s,e,nd\n")); err != nil {
		t.Fatalf("expected header-only Lizard CSV ok, got %v", err)
	}
	if res0, err := EvaluateDiffCoverage(DiffCoverageInput{
		Stack: "go", ServiceRelDir: ".", Config: &config.RepoConfig{TestPaths: []string{"**/*_test.go"}},
		Entries: []state.ChangedEntry{{Path: "README.md", Status: "M"}}, HasReport: true,
	}); err != nil || res0.Status != "PASS" {
		t.Fatalf("expected 0-coverable-line PASS, got %+v %v", res0, err)
	}
	if _, err := EvaluateDiffCoverage(DiffCoverageInput{
		Stack: "go", ServiceRelDir: ".", Config: &config.RepoConfig{TestPaths: []string{"**/*_test.go"}},
		Entries: []state.ChangedEntry{{Path: "svc.go", Status: "M"}}, HasReport: false,
	}); err == nil {
		t.Fatal("expected COVERAGE_REPORT_MISSING")
	}
	if fc := matchFileCoverage("services/api/pkg/a.go", "services/api", map[string]*FileCoverage{"pkg/a.go": {Lines: map[int]bool{1: true}}}); fc == nil {
		t.Fatal("expected stripped serviceRelDir coverage match")
	}
	if atoiDefault("notnum", 7) != 7 {
		t.Fatal("expected atoiDefault fallback")
	}
}

func TestParseLCOV(t *testing.T) {
	raw := []byte("TN:\nSF:src/app.ts\nDA:1,2\nDA:2,0\nBRDA:1,0,0,1\nBRDA:1,0,1,0\nBRDA:2,0,0,-\nend_of_record\nSF:src/app.ts\nDA:2,3\nend_of_record\n")
	cov, err := ParseLCOV(raw)
	if err != nil {
		t.Fatalf("ParseLCOV: %v", err)
	}
	fc := cov["src/app.ts"]
	if fc == nil {
		t.Fatalf("expected coverage for src/app.ts, got %v", cov)
	}
	if !fc.Lines[1] || !fc.Lines[2] {
		t.Fatalf("expected merged line hits true for lines 1 and 2, got %+v", fc.Lines)
	}
	if !fc.HasBranchStats || fc.BranchesHit != 1 || fc.BranchesTotal != 3 {
		t.Fatalf("unexpected branch stats: %+v", fc)
	}
}

func TestDiffCoverageFailsWhenNewFileMissingFromReport(t *testing.T) {
	en := true
	res, err := EvaluateDiffCoverage(DiffCoverageInput{
		Stack: "go", ServiceRelDir: ".",
		Entries:        []state.ChangedEntry{{Path: "pkg/untested.go", Status: "A"}},
		DiffLines:      map[string]map[int]bool{"pkg/untested.go": {1: true, 2: true, 3: true}},
		CoverageByFile: map[string]*FileCoverage{"pkg/other.go": {Lines: map[int]bool{1: true}}},
		HasReport:      true,
		Config:         &config.RepoConfig{Quality: config.QualityConfig{DiffCoverage: config.DiffCoverageConfig{Enabled: &en, MinLinePercent: 80}}},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Status != "FAIL" || res.LinePercent != 0 {
		t.Fatalf("expected FAIL 0%% for brand-new untested file absent from report, got %+v", res)
	}
}

func TestDiffCoverageScopesToInstrumentedRoots(t *testing.T) {
	en := true
	tsCfg := &config.RepoConfig{
		Stack:     "typescript",
		TestPaths: []string{"**/*.test.ts"},
		Quality:   config.QualityConfig{DiffCoverage: config.DiffCoverageConfig{Enabled: &en, MinLinePercent: 80}},
	}

	// Mixed monorepo diff: src/ instrumented, frontend/ and shared/ absent from report.
	res, err := EvaluateDiffCoverage(DiffCoverageInput{
		Stack:         "typescript",
		RepoRoot:      "/repo",
		ServiceRelDir: ".",
		Config:        tsCfg,
		Entries: []state.ChangedEntry{
			{Path: "src/api.ts", Status: "M"},
			{Path: "frontend/src/App.tsx", Status: "M"},
			{Path: "shared/helpers.ts", Status: "A"},
		},
		DiffLines: map[string]map[int]bool{
			"src/api.ts":           {1: true, 2: true, 3: true, 4: true, 5: true},
			"frontend/src/App.tsx": {1: true, 2: true, 3: true, 4: true, 5: true, 6: true},
			"shared/helpers.ts":    {1: true, 2: true, 3: true, 4: true},
		},
		CoverageByFile: map[string]*FileCoverage{
			"/repo/src/api.ts": {Lines: map[int]bool{1: true, 2: true, 3: true, 4: true, 5: false}},
			"/repo/index.ts":   {Lines: map[int]bool{1: true}},
		},
		HasReport: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Status != "PASS" || res.CoveredLines != 4 || res.CoverableLines != 5 {
		t.Fatalf("expected PASS 4/5 (80%%) scoped to src/, got %+v", res)
	}
	if len(res.SkippedFiles) != 2 || res.SkippedFiles[0] != "frontend/src/App.tsx" || res.SkippedFiles[1] != "shared/helpers.ts" {
		t.Fatalf("unexpected skipped files: %+v", res.SkippedFiles)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "frontend, shared") {
		t.Fatalf("expected warning listing frontend and shared, got %+v", res.Warnings)
	}

	// Untested file inside an instrumented root (src/utils/new.ts) still counts as 0% covered.
	resNested, err := EvaluateDiffCoverage(DiffCoverageInput{
		Stack:         "typescript",
		ServiceRelDir: ".",
		Config:        tsCfg,
		Entries:       []state.ChangedEntry{{Path: "src/utils/new.ts", Status: "A"}},
		DiffLines:     map[string]map[int]bool{"src/utils/new.ts": {1: true, 2: true}},
		CoverageByFile: map[string]*FileCoverage{
			"src/app.ts": {Lines: map[int]bool{1: true}},
		},
		HasReport: true,
	})
	if err != nil || resNested.Status != "FAIL" || resNested.CoverableLines != 2 || resNested.LinePercent != 0 {
		t.Fatalf("expected FAIL 0%% for untested file inside instrumented src/, got %+v %v", resNested, err)
	}

	// All changed files in uninstrumented directories pass safely with warning and explanatory note.
	resAllSkipped, err := EvaluateDiffCoverage(DiffCoverageInput{
		Stack:         "typescript",
		ServiceRelDir: ".",
		Config:        tsCfg,
		Entries:       []state.ChangedEntry{{Path: "frontend/src/App.tsx", Status: "M"}},
		DiffLines:     map[string]map[int]bool{"frontend/src/App.tsx": {1: true, 2: true}},
		CoverageByFile: map[string]*FileCoverage{
			"src/app.ts": {Lines: map[int]bool{1: true}},
		},
		HasReport: true,
	})
	if err != nil || resAllSkipped.Status != "PASS" || !strings.Contains(resAllSkipped.Note, "instrumented scope") || len(resAllSkipped.Warnings) != 1 {
		t.Fatalf("expected safe PASS with note and warning when all files skipped, got %+v %v", resAllSkipped, err)
	}

	// Go module-prefixed paths still flag pkg/untested.go as 0% covered while skipping uninstrumented dirs.
	goCfg := &config.RepoConfig{
		Stack:     "go",
		TestPaths: []string{"**/*_test.go"},
		Quality:   config.QualityConfig{DiffCoverage: config.DiffCoverageConfig{Enabled: &en, MinLinePercent: 80}},
	}
	resGoMod, err := EvaluateDiffCoverage(DiffCoverageInput{
		Stack:         "go",
		ServiceRelDir: ".",
		Config:        goCfg,
		Entries: []state.ChangedEntry{
			{Path: "pkg/untested.go", Status: "A"},
			{Path: "tools/gen.go", Status: "A"},
		},
		DiffLines: map[string]map[int]bool{
			"pkg/untested.go": {1: true, 2: true},
			"tools/gen.go":    {1: true, 2: true, 3: true},
		},
		CoverageByFile: map[string]*FileCoverage{
			"example.com/app/pkg/other.go": {Lines: map[int]bool{1: true}},
		},
		HasReport: true,
	})
	if err != nil || resGoMod.Status != "FAIL" || resGoMod.CoverableLines != 2 || len(resGoMod.SkippedFiles) != 1 || resGoMod.SkippedFiles[0] != "tools/gen.go" {
		t.Fatalf("expected Go module match to count pkg/untested.go (2 lines) and skip tools/gen.go, got %+v %v", resGoMod, err)
	}

	// ServiceRelDir != "." excludes files outside the service directory.
	resSvc, err := EvaluateDiffCoverage(DiffCoverageInput{
		Stack:         "typescript",
		RepoRoot:      "/repo",
		ServiceRelDir: "backend",
		Config:        tsCfg,
		Entries: []state.ChangedEntry{
			{Path: "backend/src/svc.ts", Status: "M"},
			{Path: "frontend/src/App.tsx", Status: "M"},
		},
		DiffLines: map[string]map[int]bool{
			"backend/src/svc.ts":   {1: true, 2: true},
			"frontend/src/App.tsx": {1: true, 2: true},
		},
		CoverageByFile: map[string]*FileCoverage{
			"/repo/backend/src/svc.ts": {Lines: map[int]bool{1: true, 2: true}},
		},
		HasReport: true,
	})
	if err != nil || resSvc.Status != "PASS" || resSvc.CoveredLines != 2 || resSvc.CoverableLines != 2 || len(resSvc.SkippedFiles) != 1 {
		t.Fatalf("expected serviceRelDir scoping to pass 2/2 and skip frontend, got %+v %v", resSvc, err)
	}

	// Empty CoverageByFile with HasReport: true fails with COVERAGE_REPORT_EMPTY instead of skipping all files.
	if _, err := EvaluateDiffCoverage(DiffCoverageInput{
		Stack:          "typescript",
		ServiceRelDir:  ".",
		Config:         tsCfg,
		Entries:        []state.ChangedEntry{{Path: "src/app.ts", Status: "M"}},
		DiffLines:      map[string]map[int]bool{"src/app.ts": {1: true}},
		CoverageByFile: map[string]*FileCoverage{},
		HasReport:      true,
	}); err == nil || !strings.Contains(err.Error(), "COVERAGE_REPORT_EMPTY") {
		t.Fatalf("expected COVERAGE_REPORT_EMPTY for empty coverage report, got %v", err)
	}

	// Blank coverage key is safely ignored while non-empty keys still establish scope.
	resBlankKey, err := EvaluateDiffCoverage(DiffCoverageInput{
		Stack:         "typescript",
		ServiceRelDir: ".",
		Config:        tsCfg,
		Entries:       []state.ChangedEntry{{Path: "frontend/app.ts", Status: "M"}},
		DiffLines:     map[string]map[int]bool{"frontend/app.ts": {1: true}},
		CoverageByFile: map[string]*FileCoverage{
			"":           {Lines: map[int]bool{1: true}},
			"src/app.ts": {Lines: map[int]bool{1: true}},
		},
		HasReport: true,
	})
	if err != nil || resBlankKey.Status != "PASS" || len(resBlankKey.SkippedFiles) != 1 {
		t.Fatalf("expected blank key ignored and frontend skipped, got %+v %v", resBlankKey, err)
	}

	// Blank-only CoverageByFile fails with COVERAGE_REPORT_EMPTY instead of skipping all files.
	if _, err := EvaluateDiffCoverage(DiffCoverageInput{
		Stack:          "typescript",
		ServiceRelDir:  ".",
		Config:         tsCfg,
		Entries:        []state.ChangedEntry{{Path: "src/app.ts", Status: "M"}},
		DiffLines:      map[string]map[int]bool{"src/app.ts": {1: true}},
		CoverageByFile: map[string]*FileCoverage{"   ": {Lines: map[int]bool{1: true}}},
		HasReport:      true,
	}); err == nil || !strings.Contains(err.Error(), "COVERAGE_REPORT_EMPTY") {
		t.Fatalf("expected COVERAGE_REPORT_EMPTY for blank-only coverage report, got %v", err)
	}

	// Unstripped absolute path (e.g., container mount mismatch) fails closed inside service dir.
	resAbsMismatch, err := EvaluateDiffCoverage(DiffCoverageInput{
		Stack:         "typescript",
		RepoRoot:      "/host/repo",
		ServiceRelDir: ".",
		Config:        tsCfg,
		Entries:       []state.ChangedEntry{{Path: "src/untested.ts", Status: "A"}},
		DiffLines:     map[string]map[int]bool{"src/untested.ts": {1: true, 2: true}},
		CoverageByFile: map[string]*FileCoverage{
			"/workspace/src/api.ts": {Lines: map[int]bool{1: true}},
		},
		HasReport: true,
	})
	if err != nil || resAbsMismatch.Status != "FAIL" || resAbsMismatch.CoverableLines != 2 || len(resAbsMismatch.SkippedFiles) != 0 {
		t.Fatalf("expected unstripped absolute path to fail closed, got %+v %v", resAbsMismatch, err)
	}

	// Path traversal ("..") and double slashes are cleaned before determining instrumented roots.
	resClean, err := EvaluateDiffCoverage(DiffCoverageInput{
		Stack:         "typescript",
		RepoRoot:      "/repo",
		ServiceRelDir: ".",
		Config:        tsCfg,
		Entries:       []state.ChangedEntry{{Path: "src/untested.ts", Status: "A"}},
		DiffLines:     map[string]map[int]bool{"src/untested.ts": {1: true, 2: true}},
		CoverageByFile: map[string]*FileCoverage{
			"/repo//other/../src/api.ts": {Lines: map[int]bool{1: true}},
		},
		HasReport: true,
	})
	if err != nil || resClean.Status != "FAIL" || resClean.CoverableLines != 2 {
		t.Fatalf("expected cleaned path to treat src/ as instrumented, got %+v %v", resClean, err)
	}

	// Symlinked RepoRoot (like macOS /var -> /private/var) still strips coverage paths accurately.
	realRoot := t.TempDir()
	realSrc := filepath.Join(realRoot, "src")
	if err := os.MkdirAll(realSrc, 0o755); err != nil {
		t.Fatal(err)
	}
	linkRoot := filepath.Join(t.TempDir(), "repo-link")
	if err := os.Symlink(realRoot, linkRoot); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	resolvedReal, err := filepath.EvalSymlinks(realRoot)
	if err != nil {
		t.Fatal(err)
	}
	resSym, err := EvaluateDiffCoverage(DiffCoverageInput{
		Stack:         "typescript",
		RepoRoot:      linkRoot,
		ServiceRelDir: ".",
		Config:        tsCfg,
		Entries: []state.ChangedEntry{
			{Path: "src/api.ts", Status: "M"},
			{Path: "frontend/App.tsx", Status: "M"},
		},
		DiffLines: map[string]map[int]bool{
			"src/api.ts":       {1: true},
			"frontend/App.tsx": {1: true},
		},
		CoverageByFile: map[string]*FileCoverage{
			filepath.Join(resolvedReal, "src", "api.ts"): {Lines: map[int]bool{1: true}},
		},
		HasReport: true,
	})
	if err != nil || resSym.Status != "PASS" || len(resSym.SkippedFiles) != 1 || resSym.SkippedFiles[0] != "frontend/App.tsx" {
		t.Fatalf("expected symlinked RepoRoot to scope src/ and skip frontend, got %+v %v", resSym, err)
	}

	// Go module root-package regression: go.mod stripping preserves root-level untested files as 0%.
	goModDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(goModDir, "go.mod"), []byte("module \"example.com/app\"\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	goRootRes, err := EvaluateDiffCoverage(DiffCoverageInput{
		Stack:         "go",
		RepoRoot:      goModDir,
		ServiceRelDir: ".",
		Config:        goCfg,
		Entries: []state.ChangedEntry{
			{Path: "helper.go", Status: "A"},
			{Path: "app/gen.go", Status: "A"},
		},
		DiffLines: map[string]map[int]bool{
			"helper.go":  {1: true, 2: true},
			"app/gen.go": {1: true, 2: true},
		},
		CoverageByFile: map[string]*FileCoverage{
			"example.com/app/main.go": {Lines: map[int]bool{1: true}},
		},
		HasReport: true,
	})
	if err != nil || goRootRes.Status != "FAIL" || goRootRes.CoverableLines != 2 || len(goRootRes.SkippedFiles) != 1 || goRootRes.SkippedFiles[0] != "app/gen.go" {
		t.Fatalf("expected Go root package to fail helper.go (2 lines) and skip app/gen.go without module collision, got %+v %v", goRootRes, err)
	}

	// ServiceRelDir precision and control-char quoting in warning labels.
	resWarnLabel, err := EvaluateDiffCoverage(DiffCoverageInput{
		Stack:         "typescript",
		ServiceRelDir: "backend",
		Config:        tsCfg,
		Entries: []state.ChangedEntry{
			{Path: "backend/src/a.ts", Status: "M"},
			{Path: "backend/scripts/gen.ts", Status: "A"},
			{Path: "bad\x1bdir/x.ts", Status: "A"},
		},
		DiffLines: map[string]map[int]bool{
			"backend/src/a.ts":       {1: true},
			"backend/scripts/gen.ts": {1: true},
			"bad\x1bdir/x.ts":        {1: true},
		},
		CoverageByFile: map[string]*FileCoverage{
			"backend/src/a.ts": {Lines: map[int]bool{1: true}},
		},
		HasReport: true,
	})
	if err != nil || len(resWarnLabel.Warnings) != 1 || !strings.Contains(resWarnLabel.Warnings[0], "backend/scripts") || !strings.Contains(resWarnLabel.Warnings[0], `\x1b`) {
		t.Fatalf("expected backend/scripts and quoted control-char dir in warning, got %+v %v", resWarnLabel, err)
	}

	// Cross-service coverage key outside ServiceRelDir does not poison scope.roots or bypass COVERAGE_REPORT_EMPTY.
	if _, err := EvaluateDiffCoverage(DiffCoverageInput{
		Stack:         "typescript",
		RepoRoot:      "/repo",
		ServiceRelDir: "services/api",
		Config:        tsCfg,
		Entries:       []state.ChangedEntry{{Path: "services/api/src/auth.ts", Status: "A"}},
		DiffLines:     map[string]map[int]bool{"services/api/src/auth.ts": {1: true, 2: true}},
		CoverageByFile: map[string]*FileCoverage{
			"/repo/services/web/App.tsx": {Lines: map[int]bool{1: true}},
		},
		HasReport: true,
	}); err == nil || !strings.Contains(err.Error(), "COVERAGE_REPORT_EMPTY") {
		t.Fatalf("expected COVERAGE_REPORT_EMPTY when coverage report only covers sibling service, got %v", err)
	}

	// go.mod trailing comment, tab separator, and quoted path with // all parse accurately.
	if got := parseGoModuleDirective("module \"example.com/a//b\" // inner-slashes\n"); got != "example.com/a//b" {
		t.Fatalf("expected quoted // preserved by parseGoModuleDirective, got %q", got)
	}
	for _, gm := range []string{
		"module example.com/app // core\n\ngo 1.24\n",
		"module\t\"example.com/app\" // quoted\n\ngo 1.24\n",
	} {
		gmDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(gmDir, "go.mod"), []byte(gm), 0o600); err != nil {
			t.Fatal(err)
		}
		gmRes, err := EvaluateDiffCoverage(DiffCoverageInput{
			Stack:          "go",
			RepoRoot:       gmDir,
			ServiceRelDir:  ".",
			Config:         goCfg,
			Entries:        []state.ChangedEntry{{Path: "helper.go", Status: "A"}},
			DiffLines:      map[string]map[int]bool{"helper.go": {1: true, 2: true}},
			CoverageByFile: map[string]*FileCoverage{"example.com/app/main.go": {Lines: map[int]bool{1: true}}},
			HasReport:      true,
		})
		if err != nil || gmRes.Status != "FAIL" || gmRes.CoverableLines != 2 {
			t.Fatalf("expected go.mod (%q) to fail root helper.go, got %+v %v", gm, gmRes, err)
		}
	}

	// Module-prefixed ".." traversal (including internal "/./" or "/x/../") fails closed.
	travDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(travDir, "go.mod"), []byte("module example.com/app\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, travKey := range []string{
		"example.com/app/../../etc/passwd",
		"example.com/./app/../../etc/passwd",
		"example.com/x/../app/../../etc/passwd",
	} {
		travRes, err := EvaluateDiffCoverage(DiffCoverageInput{
			Stack:          "go",
			RepoRoot:       travDir,
			ServiceRelDir:  ".",
			Config:         goCfg,
			Entries:        []state.ChangedEntry{{Path: "pkg/auth.go", Status: "A"}},
			DiffLines:      map[string]map[int]bool{"pkg/auth.go": {1: true, 2: true}},
			CoverageByFile: map[string]*FileCoverage{travKey: {Lines: map[int]bool{1: true}}},
			HasReport:      true,
		})
		if err != nil || travRes.Status != "FAIL" || travRes.CoverableLines != 2 {
			t.Fatalf("expected module-prefixed traversal (%q) to fail closed, got %+v %v", travKey, travRes, err)
		}
	}

	// Foreign/sibling Go module paths are dropped so COVERAGE_REPORT_EMPTY is not bypassed.
	if _, err := EvaluateDiffCoverage(DiffCoverageInput{
		Stack:         "go",
		RepoRoot:      travDir,
		ServiceRelDir: ".",
		Config:        goCfg,
		Entries:       []state.ChangedEntry{{Path: "pkg/auth.go", Status: "A"}},
		DiffLines:     map[string]map[int]bool{"pkg/auth.go": {1: true, 2: true}},
		CoverageByFile: map[string]*FileCoverage{
			"github.com/other/lib/foo.go": {Lines: map[int]bool{1: true}},
		},
		HasReport: true,
	}); err == nil || !strings.Contains(err.Error(), "COVERAGE_REPORT_EMPTY") {
		t.Fatalf("expected COVERAGE_REPORT_EMPTY for foreign-only Go module report, got %v", err)
	}

	// C1 control, Unicode BiDi format, and line/paragraph separator chars are quoted in warning labels.
	c1Res, err := EvaluateDiffCoverage(DiffCoverageInput{
		Stack:         "typescript",
		ServiceRelDir: ".",
		Config:        tsCfg,
		Entries: []state.ChangedEntry{
			{Path: "src/a.ts", Status: "M"},
			{Path: "bad\u009bdir/x.ts", Status: "A"},
			{Path: "bidi\u202edir/y.ts", Status: "A"},
			{Path: "sep\u2028dir/z.ts", Status: "A"},
		},
		DiffLines: map[string]map[int]bool{
			"src/a.ts":           {1: true},
			"bad\u009bdir/x.ts":  {1: true},
			"bidi\u202edir/y.ts": {1: true},
			"sep\u2028dir/z.ts":  {1: true},
		},
		CoverageByFile: map[string]*FileCoverage{"src/a.ts": {Lines: map[int]bool{1: true}}},
		HasReport:      true,
	})
	if err != nil || len(c1Res.Warnings) != 1 || !strings.Contains(c1Res.Warnings[0], `\u009b`) || !strings.Contains(c1Res.Warnings[0], `\u202e`) || !strings.Contains(c1Res.Warnings[0], `\u2028`) {
		t.Fatalf("expected C1, BiDi, and line-separator controls quoted in warnings, got %+v %v", c1Res, err)
	}
}

func TestWarningRecorder(t *testing.T) {
	var nilRec *WarningRecorder
	nilRec.Record("ignored")
	if nilRec.Snapshot() != nil {
		t.Fatal("expected nil snapshot from nil recorder")
	}
	if WarningRecorderFromContext(t.Context()) != nil {
		t.Fatal("expected nil recorder from context without recorder")
	}
	if WithWarningRecorder(t.Context(), nil) == nil {
		t.Fatal("expected non-nil context when attaching nil recorder")
	}
	rec := NewWarningRecorder()
	if rec.Snapshot() != nil {
		t.Fatal("expected nil snapshot before any warning recorded")
	}
	ctx := WithWarningRecorder(t.Context(), rec)
	RecordWarning(ctx, "")
	RecordWarning(ctx, "warn one")
	rec.Record("warn two")
	got := rec.Snapshot()
	if len(got) != 2 || got[0] != "warn one" || got[1] != "warn two" {
		t.Fatalf("unexpected warnings: %+v", got)
	}
	// Mutating returned snapshot must not affect internal state.
	got[0] = "mutated"
	if rec.Snapshot()[0] != "warn one" {
		t.Fatal("expected snapshot copy isolation")
	}
}
