package runtime

import (
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
)

func TestSanitizeComposeRejectsUnsafeAndGeneratesInternalNetwork(t *testing.T) {
	unsafeCases := []struct {
		name string
		json string
	}{
		{"host network", `{"services":{"app":{"image":"app:latest","network_mode":"host"}}}`},
		{"privileged", `{"services":{"app":{"image":"app:latest","privileged":true}}}`},
		{"docker socket", `{"services":{"app":{"image":"app:latest","volumes":["/var/run/docker.sock:/var/run/docker.sock"]}}}`},
		{"host ports", `{"services":{"app":{"image":"app:latest","ports":["8080:8080"]}}}`},
		{"dangerous cap", `{"services":{"app":{"image":"app:latest","cap_add":["SYS_ADMIN"]}}}`},
		{"host-gateway", `{"services":{"app":{"image":"app:latest","extra_hosts":["host.docker.internal:host-gateway"]}}}`},
	}

	for _, tc := range unsafeCases {
		if _, err := SanitizeComposeConfig([]byte(tc.json), "/repo", "run123"); err == nil {
			t.Fatalf("%s: expected rejection", tc.name)
		}
	}

	safeJSON := `{"services":{"app":{"image":"app:latest"},"redis":{"image":"redis:7"}}}`
	out, err := SanitizeComposeConfig([]byte(safeJSON), "/repo", "run123")
	if err != nil {
		t.Fatalf("expected safe compose to pass, got %v", err)
	}
	txt := string(out)
	if !strings.Contains(txt, "rtam-net-run123") || !strings.Contains(txt, "rtam-run-id: run123") {
		t.Fatalf("expected internal network & run-id label in resolved yaml:\n%s", txt)
	}
}

func TestDASTApplicabilityAndZAPExitCodes(t *testing.T) {
	cfg := &config.RepoConfig{
		Service: config.ServiceConfig{Type: "worker", ExposedSurfaces: []string{"none"}},
	}
	run, st, _, err := EvaluateDASTApplicability(cfg, 2, true)
	if err != nil || run || st != "NOT_APPLICABLE" {
		t.Fatalf("expected NOT_APPLICABLE for none surface, got run=%v st=%s err=%v", run, st, err)
	}

	cfgHTTP := &config.RepoConfig{
		Service: config.ServiceConfig{Type: "http-api", ExposedSurfaces: []string{"http"}},
	}
	if _, _, _, err := EvaluateDASTApplicability(cfgHTTP, 2, true); err == nil || !strings.Contains(err.Error(), "DAST_MISCONFIGURED") {
		t.Fatalf("expected DAST_MISCONFIGURED on http surface without startup config, got %v", err)
	}

	if st, err := MapZAPExitCode(0, ""); err != nil || st != "PASS" {
		t.Fatalf("expected ZAP 0=PASS, got %s %v", st, err)
	}
	if _, err := MapZAPExitCode(1, "sqli"); err == nil {
		t.Fatal("expected ZAP 1 to fail")
	}
	if st, err := MapZAPExitCode(2, "warn"); err != nil || st != "WARN" {
		t.Fatalf("expected ZAP 2=WARN, got %s %v", st, err)
	}
	if _, err := MapZAPExitCode(3, "crash"); err == nil || !strings.Contains(err.Error(), "DAST_SCANNER_ERROR") {
		t.Fatalf("expected ZAP 3=DAST_SCANNER_ERROR, got %v", err)
	}

	// Nuclei JSONL parser must count matches (since nuclei exits 0 on findings).
	jsonl := []byte("{\"template-id\":\"rtam-authz-idor-probe\",\"matched-at\":\"http://app/actuator/env\"}\n")
	if n := countNucleiJSONLFindings(jsonl); n != 1 {
		t.Fatalf("expected 1 nuclei finding, got %d", n)
	}
	hdrs := buildAuthHeaderList(&AuthSeedPayload{
		Headers: map[string]string{"Authorization": "Bearer secret"},
		Cookies: map[string]string{"sid": "abc"},
	})
	if len(hdrs) != 2 {
		t.Fatalf("expected 2 formatted auth headers, got %v", hdrs)
	}
}
