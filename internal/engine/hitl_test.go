package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
)

func TestCanAutoApproveLocalDepsAndSafeTier1AutoConfirm(t *testing.T) {
	if !CanAutoApproveLocalDeps(false, true, true, true) {
		t.Fatal("expected clean local patch/minor deps allowed")
	}
	if CanAutoApproveLocalDeps(true, true, true, true) {
		t.Fatal("expected CI mode to forbid deps auto-approval")
	}
	if CanAutoApproveLocalDeps(false, false, true, true) || CanAutoApproveLocalDeps(false, true, false, true) || CanAutoApproveLocalDeps(false, true, true, false) {
		t.Fatal("expected dirty OSV/license/major bump to forbid deps auto-approval")
	}

	safe := SafeTier1Req{
		DetectedTier: 1, EffectiveTier: 1, TargetTier: 1, TargetCount: 2,
		HasEcho: true, TargetFiles: []string{"internal/foo/bar.go", "internal/foo/bar_test.go"},
	}
	if !IsSafeTier1AutoConfirm(safe) {
		t.Fatal("expected safe auto-detected Tier 1 run to auto-confirm")
	}
	for name, mod := range map[string]func(*SafeTier1Req){
		"ci_mode":       func(r *SafeTier1Req) { r.CIMode = true },
		"explicit_req":  func(r *SafeTier1Req) { r.RequestedTier = 1 },
		"effective_t2":  func(r *SafeTier1Req) { r.EffectiveTier = 2 },
		"effective_t0":  func(r *SafeTier1Req) { r.EffectiveTier = 0 },
		"configured_t2": func(r *SafeTier1Req) { r.ConfiguredTier = 2 },
		"sticky_ai_t2":  func(r *SafeTier1Req) { r.AITier = 2 },
		"too_many":      func(r *SafeTier1Req) { r.TargetCount = 6 },
		"contract":      func(r *SafeTier1Req) { r.ContractsTouched = []string{"api/openapi.yaml"} },
		"no_echo":       func(r *SafeTier1Req) { r.HasEcho = false },
		"auth":          func(r *SafeTier1Req) { r.TargetFiles = []string{"internal/auth/jwt.go"} },
		"traversal":     func(r *SafeTier1Req) { r.TargetFiles = []string{"../outside.go"} },
		"win_backslash": func(r *SafeTier1Req) { r.TargetFiles = []string{`internal\payments\charge.go`} },
		"workflow":      func(r *SafeTier1Req) { r.TargetFiles = []string{".github/workflows/ci.yml"} },
		"cargo_lock":    func(r *SafeTier1Req) { r.TargetFiles = []string{"Cargo.lock"} },
		"env_file":      func(r *SafeTier1Req) { r.TargetFiles = []string{".env.local"} },
		"openapi_file":  func(r *SafeTier1Req) { r.TargetFiles = []string{"api/openapi.yaml"} },
	} {
		tc := safe
		mod(&tc)
		if IsSafeTier1AutoConfirm(tc) {
			t.Fatalf("%s: expected auto-confirm denied for %+v", name, tc)
		}
	}
}

func TestAutoSafeTier1EndToEndCheckArchitectAndVerifyFast(t *testing.T) {
	ctx := context.Background()
	_, eng := setupTestEngine(t, gates.GateHooks{
		RunSecretScan:     func(context.Context, string) error { return nil },
		RunFastStackGates: func(context.Context, string, string, *config.RepoConfig) (int, error) { return 3, nil },
	})
	st, err := eng.Start(ctx, StartOptions{Slug: "minor-helper-fix", BaselineUnitTests: 3})
	if err != nil {
		t.Fatal(err)
	}
	writeImpactMapWithTarget(t, st.RunDir, "internal/foo/bar.go", 1, map[string]any{
		"goal":              "Tighten helper formatting.",
		"in_scope":          []string{"Update formatting in internal/foo/bar.go."},
		"out_of_scope":      []string{"No contract or auth changes."},
		"user_flows":        []string{"Formatter returns trimmed text."},
		"affected_surfaces": []string{"internal package"},
		"assumptions":       []string{"Pure helper change."},
	})
	archResp, err := eng.CheckArchitect(ctx, st.RunID)
	if err != nil || archResp.Status != "READY" {
		t.Fatalf("expected auto-confirmed Tier 1 READY, got resp=%+v err=%v", archResp, err)
	}
	icRaw, err := os.ReadFile(filepath.Join(st.RunDir, "intent-confirmation.json"))
	if err != nil {
		t.Fatalf("expected intent-confirmation.json written: %v", err)
	}
	var ic struct {
		ConfirmedBy   string `json:"confirmed_by"`
		ImpactMapHash string `json:"impact_map_hash"`
	}
	if err := json.Unmarshal(icRaw, &ic); err != nil || ic.ConfirmedBy != "auto_safe_tier1" || ic.ImpactMapHash == "" {
		t.Fatalf("expected valid hash-pinned auto confirmation, got %+v err=%v", ic, err)
	}
	fastResp, err := eng.VerifyFast(ctx, st.RunID)
	if err != nil || fastResp.Status != "PASS" {
		t.Fatalf("expected VerifyFast PASS after auto_safe_tier1, got resp=%+v err=%v", fastResp, err)
	}
}
