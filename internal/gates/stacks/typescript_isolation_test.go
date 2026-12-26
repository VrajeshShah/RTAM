package stacks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
)

func TestDefaultTSUnitCmdIsolatesCoverageDir(t *testing.T) {
	svcDir := t.TempDir()
	reportsDir := filepath.Join(t.TempDir(), "reports")
	unitReport := filepath.Join(reportsDir, "ts-junit.xml")
	wantCovDir := filepath.Join(reportsDir, "coverage")

	vitestCmd := defaultTSUnitCmd(svcDir, reportsDir, unitReport)
	if !strings.Contains(vitestCmd, wantCovDir) || !strings.Contains(vitestCmd, "--coverage.clean=false") {
		t.Fatalf("expected vitest cmd to isolate coverage dir and disable clean, got: %s", vitestCmd)
	}

	if err := os.WriteFile(filepath.Join(svcDir, "jest.config.js"), []byte("module.exports={};"), 0o600); err != nil {
		t.Fatal(err)
	}
	jestCmd := defaultTSUnitCmd(svcDir, reportsDir, unitReport)
	if !strings.Contains(jestCmd, `--coverageDirectory="`+wantCovDir+`"`) {
		t.Fatalf("expected jest cmd to isolate coverageDirectory, got: %s", jestCmd)
	}

	// Verify loadTSCoverage discovers cobertura-coverage.xml inside <reportsDir>/coverage.
	if err := os.MkdirAll(wantCovDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cobertura := `<?xml version="1.0"?><coverage><packages><package><classes><class filename="app.ts"><lines><line number="1" hits="1"/></lines></class></classes></package></packages></coverage>`
	if err := os.WriteFile(filepath.Join(wantCovDir, "cobertura-coverage.xml"), []byte(cobertura), 0o600); err != nil {
		t.Fatal(err)
	}
	cov, ok := loadTSCoverage(StackContext{ReportsDir: reportsDir, Config: &config.RepoConfig{}}, filepath.Join(reportsDir, "cobertura-coverage.xml"))
	if !ok || cov["app.ts"] == nil || !cov["app.ts"].Lines[1] {
		t.Fatalf("expected loadTSCoverage to load isolated coverage report, got ok=%t cov=%+v", ok, cov)
	}
}
