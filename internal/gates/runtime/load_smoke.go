package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
)

// LoadSmokeReq configures a short smoke load test against a live endpoint.
type LoadSmokeReq struct {
	RunID     string
	NetName   string
	Config    *config.RepoConfig
	Env       *ContainerEnv
	TargetURL string
}

// LoadSmokeOutcome captures normalized smoke load test results.
type LoadSmokeOutcome struct {
	Status     string  `json:"status"` // PASS | FAIL | SKIPPED | NOT_APPLICABLE
	Tool       string  `json:"tool,omitempty"`
	P95MS      float64 `json:"p95_ms,omitempty"`
	MaxP95MS   int     `json:"max_p95_ms,omitempty"`
	ErrorCount int     `json:"error_count,omitempty"`
	Reason     string  `json:"reason,omitempty"`
}

// BuildK6Script produces a deterministic k6 smoke test enforcing 0% HTTP errors and p95 ceiling
// using constant-arrival-rate so actual request rate matches rps regardless of response latency.
func BuildK6Script(targetURL string, rps, durationSec, maxP95MS int) string {
	return fmt.Sprintf(`import http from 'k6/http';
import { check } from 'k6';

export const options = {
  scenarios: {
    smoke: {
      executor: 'constant-arrival-rate',
      rate: %d,
      timeUnit: '1s',
      duration: '%ds',
      preAllocatedVUs: %d,
      maxVUs: %d,
    },
  },
  thresholds: {
    http_req_failed: ['rate==0'],
    http_req_duration: ['p(95)<%d'],
  },
};

export default function () {
  const res = http.get(%q);
  check(res, { 'status < 400': (r) => r.status >= 200 && r.status < 400 });
}
`, rps, durationSec, rps, rps*2, maxP95MS, targetURL)
}

// ParseVegetaReportJSON validates vegeta JSON report output against 0% error rate and maxP95MS.
func ParseVegetaReportJSON(data []byte, maxP95MS int) (LoadSmokeOutcome, error) {
	var doc struct {
		Requests    int            `json:"requests"`
		Success     float64        `json:"success"`
		StatusCodes map[string]int `json:"status_codes"`
		Latencies   struct {
			P95 int64 `json:"p95"`
		} `json:"latencies"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return LoadSmokeOutcome{Status: "FAIL", Tool: "vegeta", MaxP95MS: maxP95MS}, fmt.Errorf("LOAD_SMOKE_PARSE_ERROR: %w", err)
	}
	p95MS := float64(doc.Latencies.P95) / 1e6
	errCount := 0
	for code, count := range doc.StatusCodes {
		if strings.HasPrefix(code, "5") || strings.HasPrefix(code, "4") || code == "0" {
			errCount += count
		}
	}
	res := LoadSmokeOutcome{
		Status:     "PASS",
		Tool:       "vegeta",
		P95MS:      p95MS,
		MaxP95MS:   maxP95MS,
		ErrorCount: errCount,
	}
	if errCount > 0 || (doc.Requests > 0 && doc.Success < 1.0) {
		res.Status = "FAIL"
		res.Reason = fmt.Sprintf("smoke load recorded %d error response(s) (success=%.2f)", errCount, doc.Success)
		return res, fmt.Errorf("PERF_LOAD_SMOKE_FAILED: %s", res.Reason)
	}
	if p95MS > float64(maxP95MS) {
		res.Status = "FAIL"
		res.Reason = fmt.Sprintf("smoke load p95 %.1fms exceeds max_p95_ms %dms", p95MS, maxP95MS)
		return res, fmt.Errorf("PERF_LOAD_SMOKE_FAILED: %s", res.Reason)
	}
	return res, nil
}

// RunSmokeLoadTest executes a short k6 or vegeta smoke pass when perf.load_enabled is true.
func RunSmokeLoadTest(ctx context.Context, req LoadSmokeReq) (LoadSmokeOutcome, error) {
	if gates.IsSkipPerf(ctx) {
		return LoadSmokeOutcome{Status: "SKIPPED", Reason: "opted out via --skip-perf"}, nil
	}
	if req.Config == nil || !req.Config.Perf.LoadEnabled {
		return LoadSmokeOutcome{Status: "SKIPPED", Reason: "perf.load_enabled is false"}, nil
	}
	target := resolveLoadTargetURL(req)
	if target == "" {
		return LoadSmokeOutcome{Status: "SKIPPED", Reason: "no perf.target_url or dast.health_url configured"}, nil
	}
	if req.NetName != "" && req.Config.Perf.TargetURL == "" {
		if u, uerr := url.Parse(target); uerr == nil && strings.EqualFold(u.Hostname(), "app") {
			return LoadSmokeOutcome{
				Status: "SKIPPED",
				Reason: "host k6/vegeta cannot reach internal Docker alias " + u.Host + "; set a host-reachable perf.target_url",
			}, nil
		}
	}
	rps, dur, maxP95 := resolveLoadDefaults(req.Config.Perf)
	tool, bin := detectLoadTool(req.Config.Perf.LoadTool)
	if tool == "" {
		return LoadSmokeOutcome{Status: "SKIPPED", Reason: "neither k6 nor vegeta found on PATH"}, nil
	}
	timeout := time.Duration(dur+15) * time.Second
	ctxTO, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if tool == "k6" {
		return execK6Smoke(ctxTO, bin, target, rps, dur, maxP95)
	}
	return execVegetaSmoke(ctxTO, bin, target, rps, dur, maxP95)
}

func resolveLoadTargetURL(req LoadSmokeReq) string {
	if req.TargetURL != "" {
		return req.TargetURL
	}
	if req.Config.Perf.TargetURL != "" {
		return req.Config.Perf.TargetURL
	}
	return req.Config.DAST.HealthURL
}

func resolveLoadDefaults(perf config.PerfConfig) (rps, dur, maxP95 int) {
	rps = perf.LoadRPS
	if rps <= 0 {
		rps = 10
	}
	dur = perf.LoadDurationSeconds
	if dur <= 0 {
		dur = 5
	}
	maxP95 = perf.MaxP95MS
	if maxP95 <= 0 {
		maxP95 = 500
	}
	return rps, dur, maxP95
}

func detectLoadTool(preferred string) (string, string) {
	p := strings.ToLower(strings.TrimSpace(preferred))
	switch p {
	case "k6":
		if path, err := exec.LookPath("k6"); err == nil {
			return "k6", path
		}
		return "", ""
	case "vegeta":
		if path, err := exec.LookPath("vegeta"); err == nil {
			return "vegeta", path
		}
		return "", ""
	default:
		if path, err := exec.LookPath("k6"); err == nil {
			return "k6", path
		}
		if path, err := exec.LookPath("vegeta"); err == nil {
			return "vegeta", path
		}
		return "", ""
	}
}

func execK6Smoke(ctx context.Context, bin, target string, rps, dur, maxP95 int) (LoadSmokeOutcome, error) {
	tmpDir, err := os.MkdirTemp("", "rtam-k6-*")
	if err != nil {
		return LoadSmokeOutcome{Status: "FAIL", Tool: "k6"}, err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	scriptPath := filepath.Join(tmpDir, "smoke.js")
	if err := os.WriteFile(scriptPath, []byte(BuildK6Script(target, rps, dur, maxP95)), 0o600); err != nil {
		return LoadSmokeOutcome{Status: "FAIL", Tool: "k6"}, err
	}
	cmd := exec.CommandContext(ctx, bin, "run", "--quiet", scriptPath)
	out, kerr := cmd.CombinedOutput()
	if kerr != nil {
		return LoadSmokeOutcome{Status: "FAIL", Tool: "k6", MaxP95MS: maxP95, Reason: strings.TrimSpace(string(out))},
			fmt.Errorf("PERF_LOAD_SMOKE_FAILED (k6): %w\n%s", kerr, strings.TrimSpace(string(out)))
	}
	return LoadSmokeOutcome{Status: "PASS", Tool: "k6", MaxP95MS: maxP95}, nil
}

func execVegetaSmoke(ctx context.Context, bin, target string, rps, dur, maxP95 int) (LoadSmokeOutcome, error) {
	atk := exec.CommandContext(ctx, bin, "attack", fmt.Sprintf("-rate=%d", rps), fmt.Sprintf("-duration=%ds", dur))
	atk.Stdin = strings.NewReader("GET " + target + "\n")
	var atkOut, atkErr bytes.Buffer
	atk.Stdout = &atkOut
	atk.Stderr = &atkErr
	if err := atk.Run(); err != nil {
		return LoadSmokeOutcome{Status: "FAIL", Tool: "vegeta", MaxP95MS: maxP95},
			fmt.Errorf("PERF_LOAD_SMOKE_FAILED (vegeta attack): %w\n%s", err, atkErr.String())
	}
	rep := exec.CommandContext(ctx, bin, "report", "-type=json")
	rep.Stdin = bytes.NewReader(atkOut.Bytes())
	repOut, err := rep.CombinedOutput()
	if err != nil {
		return LoadSmokeOutcome{Status: "FAIL", Tool: "vegeta", MaxP95MS: maxP95},
			errors.Join(fmt.Errorf("PERF_LOAD_SMOKE_FAILED (vegeta report): %w", err), errors.New(string(repOut)))
	}
	return ParseVegetaReportJSON(repOut, maxP95)
}
