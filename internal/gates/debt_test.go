package gates

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScanDebt(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.go"), []byte("package main\n// TODO: tighten timeout\n// FIXME: handle empty input\nvar s = \"TODO in string literal\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "node_modules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "node_modules", "skip.js"), []byte("// HACK: ignored\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	items := ScanDebt(dir)
	if len(items) != 2 || items[0].Marker != "TODO" || items[1].Marker != "FIXME" {
		t.Fatalf("expected 2 debt items excluding node_modules, got %+v", items)
	}
}
