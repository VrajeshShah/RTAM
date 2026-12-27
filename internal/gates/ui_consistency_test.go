package gates

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

func TestCheckUIConsistencyAndDetectUIGovernance(t *testing.T) {
	repo := t.TempDir()
	primDir := filepath.Join(repo, "src", "components", "ui")
	if err := os.MkdirAll(primDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "src", "app.css"), []byte(":root { --brand: #112233; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pageFile := filepath.Join(repo, "src", "page.tsx")
	if err := os.WriteFile(pageFile, []byte("export const P = () => <button style={{color:'#ff0000'}}>Hi</button>;\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	uiCfg, ok := config.DetectUIGovernance(repo)
	if !ok || uiCfg.DesignTokens != "src/app.css" || uiCfg.PrimitivesDir != "src/components/ui" {
		t.Fatalf("unexpected DetectUIGovernance: %+v ok=%v", uiCfg, ok)
	}
	warns, err := CheckUIConsistency(repo, ".", []state.ChangedEntry{{Path: "src/page.tsx", Status: "A"}}, &config.RepoConfig{UI: uiCfg})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(warns, "\n")
	if !strings.Contains(joined, "UI_TOKEN_DRIFT") || !strings.Contains(joined, "UI_PRIMITIVE_REUSE") {
		t.Fatalf("expected both token drift and primitive reuse warnings, got:\n%s", joined)
	}
	// Missing design_tokens path fails fast.
	if _, err := CheckUIConsistency(repo, ".", nil, &config.RepoConfig{UI: config.UIConfig{EnforceConsistency: true, DesignTokens: "missing.css"}}); err == nil {
		t.Fatal("expected error for missing design_tokens path")
	}
}
