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

	// Dead-code filtering to diff lines only.
	diags := FilterDeadCodeByDiff([]DeadCodeDiagnostic{
		{File: "svc.go", Line: 5, Message: "old unused"},
		{File: "svc.go", Line: 10, Message: "new unused"},
	}, added)
	if len(diags) != 1 || diags[0].Line != 10 {
		t.Fatalf("expected only line 10 dead-code diag, got %+v", diags)
	}
}
