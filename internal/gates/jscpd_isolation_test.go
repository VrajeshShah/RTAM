package gates

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

func TestRunJSCPDIsolatedFromReportsDirDeletion(t *testing.T) {
	t.Setenv("RTAM_HOME", t.TempDir())
	repo := t.TempDir()
	reportsDir := filepath.Join(t.TempDir(), "reports")
	if err := os.MkdirAll(reportsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(repo, "app.ts"), "export const x = 1;\n")

	binDir := t.TempDir()
	// Simulate concurrent Vitest deleting reportsDir right before jscpd writes its report.
	fakeJSCPD := filepath.Join(binDir, "jscpd")
	script := "#!/bin/sh\nrm -rf \"" + reportsDir + "\"\nprev=\"\"\nfor a in \"$@\"; do\n  if [ \"$prev\" = \"--output\" ]; then echo '{\"duplicates\":[]}' > \"$a/jscpd-report.json\"; fi\n  prev=\"$a\"\ndone\n"
	if err := os.WriteFile(fakeJSCPD, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)

	cfg := &config.RepoConfig{Stack: "typescript", TestPaths: []string{"**/*.test.ts"}}
	res, err := RunJSCPD(context.Background(), ScannerContext{
		RepoRoot: repo, ServiceRelDir: ".", ReportsDir: reportsDir,
		Entries: []state.ChangedEntry{{Path: "app.ts", Status: "M"}},
	}, cfg, 1)
	if err != nil || res.Status != "PASS" {
		t.Fatalf("expected isolated RunJSCPD to PASS even when reportsDir is deleted concurrently, got res=%+v err=%v", res, err)
	}
}
