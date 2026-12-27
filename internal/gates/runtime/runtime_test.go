package runtime

import (
	"os"
	"os/exec"
	"path/filepath"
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
		{"relative parent traversal", `{"services":{"app":{"image":"app:latest","volumes":["../../etc:/host-etc"]}}}`},
		{"unprefixed parent traversal", `{"services":{"app":{"image":"app:latest","volumes":["foo/../../etc:/data"]}}}`},
		{"long syntax parent traversal", `{"services":{"app":{"image":"app:latest","volumes":[{"type":"bind","source":"../outside","target":"/data"}]}}}`},
		{"host ports", `{"services":{"app":{"image":"app:latest","ports":["8080:8080"]}}}`},
		{"dangerous cap", `{"services":{"app":{"image":"app:latest","cap_add":["SYS_ADMIN"]}}}`},
		{"host-gateway", `{"services":{"app":{"image":"app:latest","extra_hosts":["host.docker.internal:host-gateway"]}}}`},
		{"apparmor unconfined", `{"services":{"app":{"image":"app:latest","security_opt":["apparmor=unconfined"]}}}`},
		{"seccomp unconfined", `{"services":{"app":{"image":"app:latest","security_opt":["seccomp:unconfined"]}}}`},
		{"label disable", `{"services":{"app":{"image":"app:latest","security_opt":["label=disable"]}}}`},
	}

	for _, tc := range unsafeCases {
		if _, err := SanitizeComposeConfig([]byte(tc.json), "/repo", "run123"); err == nil {
			t.Fatalf("%s: expected rejection", tc.name)
		}
	}

	safeJSON := `{"services":{"app":{"image":"app:latest","volumes":["foo/bar:/data"]},"redis":{"image":"redis:7"}}}`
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
}

func TestZAPAuthPropertiesAndSecretRedaction(t *testing.T) {
	hdrs := buildAuthHeaderList(&AuthSeedPayload{
		Headers: map[string]string{"Authorization": "Bearer secret$quote\"'\nline\\2"},
		Cookies: map[string]string{"sid": "abc"},
	})
	if len(hdrs) != 2 {
		t.Fatalf("expected 2 formatted auth headers, got %v", hdrs)
	}
	zapArgs, _, _, extraFlags, propFile, err := buildZAPCommandSpec(&ContainerEnv{}, DASTContext{
		RunDir: t.TempDir(), RunID: "run1",
		Config: &config.RepoConfig{GateImages: config.GateImagesConfig{DAST: "rtam-gates-dast:ci"}, DAST: config.DASTConfig{HealthURL: "http://app:8080/health"}},
	}, "rtam-net-run1", &AuthSeedPayload{Headers: map[string]string{"Authorization": "Bearer s$cr'et"}})
	if err != nil {
		t.Fatal(err)
	}
	joinedArgs := strings.Join(append(zapArgs, extraFlags...), " ")
	if strings.Contains(joinedArgs, "s$cr'et") || !strings.Contains(joinedArgs, "-configfile /zap-auth.prop") {
		t.Fatalf("expected secrets out of ZAP CLI args and written to /zap-auth.prop, got: %s", joinedArgs)
	}
	if len(propFile) != 2 {
		t.Fatalf("expected zap-wrk dir and zap-auth.prop cleanup paths returned, got: %v", propFile)
	}
	for _, p := range propFile {
		defer func(path string) { _ = os.RemoveAll(path) }(p)
	}

	seed := &AuthSeedPayload{Headers: map[string]string{"Authorization": "Bearer topsecret123"}}
	p1, err := writeZAPAuthPropertiesFile("", seed)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(p1) }()
	p2, err := writeZAPAuthPropertiesFile("", seed)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(p2) }()
	if p1 == p2 {
		t.Fatalf("expected distinct temp paths when runDir empty, got %s", p1)
	}
	if redacted := scrubSecrets("error: Bearer topsecret123 leaked", seed); strings.Contains(redacted, "topsecret123") || !strings.Contains(redacted, "[REDACTED]") {
		t.Fatalf("expected secret scrubbed, got %q", redacted)
	}
}

func TestSchemathesisAuthWrapperPreservesBaseURL(t *testing.T) {
	dir := t.TempDir()
	hdrFile, err := writeAuthHeadersFile(dir, "rtam-st-*.txt", &AuthSeedPayload{
		Headers: map[string]string{"Authorization": "Bearer s$cr'et"},
	})
	if err != nil {
		t.Fatal(err)
	}
	args := buildSchemathesisArgs(&ContainerEnv{}, DASTContext{
		RunID: "run1", Config: &config.RepoConfig{GateImages: config.GateImagesConfig{DAST: "rtam-gates-dast:ci"}},
	}, "rtam-net-run1", "/repo/openapi.yaml", "http://app:8080", hdrFile)

	shIdx := -1
	for i := range args {
		if args[i] == "sh" && i+2 < len(args) && args[i+1] == "-c" {
			shIdx = i + 2
			break
		}
	}
	if shIdx < 0 {
		t.Fatalf("expected sh -c wrapper in args: %v", args)
	}
	fakeBin := filepath.Join(dir, "schemathesis")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", args[shIdx], "rtam-schemathesis", "http://app:8080", hdrFile)
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("wrapper failed: %v\n%s", err, out)
	}
	got := string(out)
	if !strings.Contains(got, "--url\nhttp://app:8080\n") || !strings.Contains(got, "-H\nAuthorization: Bearer s$cr'et\n") {
		t.Fatalf("unexpected schemathesis argv:\n%s", got)
	}
}
