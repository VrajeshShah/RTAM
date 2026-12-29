package gates

import (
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
