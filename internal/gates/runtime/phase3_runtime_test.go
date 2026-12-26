package runtime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
)

func TestParseUIRuntimeReportAndSkips(t *testing.T) {
	passJSON := []byte(`{"base_url":"http://app:8787","console_errors":[],"page_errors":[],"failed_requests":[],"overflows":[],"axe_violations":[],"screenshots":["viewport-375x812.png"]}`)
	res, err := ParseUIRuntimeReport(passJSON)
	if err != nil || res.Status != "PASS" || len(res.Screenshots) != 1 {
		t.Fatalf("expected PASS with screenshot, got res=%+v err=%v", res, err)
	}

	failJSON := []byte(`{"base_url":"http://app:8787","console_errors":["TypeError"],"page_errors":[],"failed_requests":[],"overflows":["horizontal overflow at 375x812"],"axe_violations":["serious: color-contrast"],"screenshots":[]}`)
	res, err = ParseUIRuntimeReport(failJSON)
	if err == nil || res.Status != "FAIL" || len(res.Findings) != 3 || !strings.Contains(err.Error(), "UI_RUNTIME_AUDIT_FAILED") {
		t.Fatalf("expected FAIL with 3 findings, got res=%+v err=%v", res, err)
	}

	na, err := RunUIRuntimeAudit(context.Background(), UIRuntimeReq{HasUI: false})
	if err != nil || na.Status != "NOT_APPLICABLE" {
		t.Fatalf("expected NOT_APPLICABLE, got %+v %v", na, err)
	}
	sk1, err := RunUIRuntimeAudit(context.Background(), UIRuntimeReq{HasUI: true, HasUIInDiff: false})
	if err != nil || sk1.Status != "SKIPPED" {
		t.Fatalf("expected SKIPPED without UI diff, got %+v %v", sk1, err)
	}
	sk2, err := RunUIRuntimeAudit(context.Background(), UIRuntimeReq{HasUI: true, HasUIInDiff: true, Config: &config.RepoConfig{}})
	if err != nil || sk2.Status != "SKIPPED" {
		t.Fatalf("expected SKIPPED when runtime_enabled=false, got %+v %v", sk2, err)
	}

	// Fake container runtime exercises execUIRuntimeContainer + resolveUIBaseURL cleanly.
	binDir := t.TempDir()
	fakeDocker := filepath.Join(binDir, "docker")
	writeExecScript(t, fakeDocker, "#!/bin/sh\necho '"+string(passJSON)+"'\n")
	uiCfg := &config.RepoConfig{
		DAST: config.DASTConfig{HealthURL: "http://app:8787/health"},
		UI:   config.UIConfig{RuntimeEnabled: true, RunnerImage: "example/playwright:1"},
	}
	out, err := RunUIRuntimeAudit(context.Background(), UIRuntimeReq{
		RunID: "r1", RunDir: t.TempDir(), NetName: "rtam-net-r1",
		Env: &ContainerEnv{Binary: fakeDocker}, Config: uiCfg, HasUI: true, HasUIInDiff: true,
	})
	if err != nil || out.Status != "PASS" {
		t.Fatalf("expected fake UI runtime PASS, got %+v %v", out, err)
	}
}

func TestBuildK6ScriptAndParseVegetaReport(t *testing.T) {
	script := BuildK6Script("http://app:8787/health", 10, 5, 300)
	if !strings.Contains(script, "rate==0") || !strings.Contains(script, "p(95)<300") || !strings.Contains(script, "http://app:8787/health") {
		t.Fatalf("unexpected k6 script: %s", script)
	}

	passRep := []byte(`{"requests":50,"success":1.0,"status_codes":{"200":50},"latencies":{"p95":120000000}}`)
	res, err := ParseVegetaReportJSON(passRep, 300)
	if err != nil || res.Status != "PASS" || res.P95MS != 120 {
		t.Fatalf("expected PASS with p95=120ms, got res=%+v err=%v", res, err)
	}

	errRep := []byte(`{"requests":50,"success":0.96,"status_codes":{"200":48,"500":2},"latencies":{"p95":80000000}}`)
	res, err = ParseVegetaReportJSON(errRep, 300)
	if err == nil || res.Status != "FAIL" || res.ErrorCount != 2 {
		t.Fatalf("expected FAIL with 2 errors, got res=%+v err=%v", res, err)
	}

	slowRep := []byte(`{"requests":50,"success":1.0,"status_codes":{"200":50},"latencies":{"p95":650000000}}`)
	res, err = ParseVegetaReportJSON(slowRep, 300)
	if err == nil || res.Status != "FAIL" || !strings.Contains(err.Error(), "p95") {
		t.Fatalf("expected FAIL on p95 ceiling, got res=%+v err=%v", res, err)
	}

	sk, err := RunSmokeLoadTest(context.Background(), LoadSmokeReq{Config: &config.RepoConfig{}})
	if err != nil || sk.Status != "SKIPPED" {
		t.Fatalf("expected SKIPPED when load_enabled=false, got %+v %v", sk, err)
	}

	skOptOut, err := RunSmokeLoadTest(gates.WithSkipPerf(context.Background()), LoadSmokeReq{
		TargetURL: "http://app:8787/health",
		Config:    &config.RepoConfig{Perf: config.PerfConfig{LoadEnabled: true}},
	})
	if err != nil || skOptOut.Status != "SKIPPED" || !strings.Contains(skOptOut.Reason, "--skip-perf") {
		t.Fatalf("expected SKIPPED via --skip-perf, got %+v %v", skOptOut, err)
	}

	// Fake k6 and vegeta on PATH exercise RunSmokeLoadTest end-to-end.
	binDir := t.TempDir()
	writeExecScript(t, filepath.Join(binDir, "k6"), "#!/bin/sh\nexit 0\n")
	writeExecScript(t, filepath.Join(binDir, "vegeta"), "#!/bin/sh\nif [ \"$1\" = \"report\" ]; then echo '"+string(passRep)+"'; fi\nexit 0\n")
	t.Setenv("PATH", binDir)

	k6Res, err := RunSmokeLoadTest(context.Background(), LoadSmokeReq{
		Config: &config.RepoConfig{DAST: config.DASTConfig{HealthURL: "http://app:8787/health"}, Perf: config.PerfConfig{LoadEnabled: true, LoadTool: "k6"}},
	})
	if err != nil || k6Res.Status != "PASS" || k6Res.Tool != "k6" {
		t.Fatalf("expected k6 smoke PASS, got %+v %v", k6Res, err)
	}
	vegRes, err := RunSmokeLoadTest(context.Background(), LoadSmokeReq{
		Config: &config.RepoConfig{Perf: config.PerfConfig{LoadEnabled: true, LoadTool: "vegeta", TargetURL: "http://app:8787/health", MaxP95MS: 300}},
	})
	if err != nil || vegRes.Status != "PASS" || vegRes.Tool != "vegeta" {
		t.Fatalf("expected vegeta smoke PASS, got %+v %v", vegRes, err)
	}
}

func writeExecScript(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}
