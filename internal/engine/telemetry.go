package engine

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/rtam-dev/rtam/internal/config"
)

const maxTelemetryReadBytes = 256 * 1024

// StepRecord captures one append-only stage timing event under ~/.rtam/projects/<id>/telemetry/steps.jsonl.
type StepRecord struct {
	RunID           string `json:"run_id"`
	Stage           string `json:"stage"`
	Tier            int    `json:"tier"`
	DurationMS      int64  `json:"duration_ms"`
	Tokens          int64  `json:"tokens,omitempty"`
	OutputBytes     int64  `json:"output_bytes,omitempty"`
	OutputTokensEst int64  `json:"output_tokens_est,omitempty"`
	HumanRequired   bool   `json:"human_required"`
	Outcome         string `json:"outcome"`
	RecordedAt      string `json:"recorded_at"`
}

// StepEstimate summarizes rolling median duration, optional token counts, and human-involvement rate for one stage.
type StepEstimate struct {
	Stage              string `json:"stage"`
	P50MS              int64  `json:"p50_ms"`
	P50Tokens          int64  `json:"p50_tokens,omitempty"`
	P50OutputTokensEst int64  `json:"p50_output_tokens_est,omitempty"`
	HumanRequired      bool   `json:"human_required"`
	Runs               int    `json:"runs"`
}

// EstimateTokens computes a lightweight harness-independent token proxy (~4 bytes/token).
func EstimateTokens(byteLen int) int64 {
	if byteLen <= 0 {
		return 0
	}
	q := int64(byteLen) / 4
	if int64(byteLen)%4 != 0 {
		q++
	}
	return q
}

// TelemetryPath returns ~/.rtam/projects/<project_id>/telemetry/steps.jsonl.
func TelemetryPath(ctx context.Context, repoRoot string) (string, error) {
	_, projDir, err := config.ProjectDir(ctx, repoRoot)
	if err != nil {
		return "", err
	}
	return filepath.Join(projDir, "telemetry", "steps.jsonl"), nil
}

// RecordStepTelemetry appends a JSONL timing row best-effort (never fails a workflow step).
func RecordStepTelemetry(ctx context.Context, repoRoot string, rec StepRecord) {
	if strings.TrimSpace(repoRoot) == "" || strings.TrimSpace(rec.Stage) == "" {
		return
	}
	path, err := TelemetryPath(ctx, repoRoot)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	if info, serr := os.Lstat(path); serr == nil && !info.Mode().IsRegular() {
		return
	}
	if rec.RecordedAt == "" {
		rec.RecordedAt = time.Now().UTC().Format(time.RFC3339)
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(append(raw, '\n'))
	_ = f.Close()
}

// LoadStepEstimates reads up to the trailing 256 KiB of steps.jsonl and returns rolling per-stage p50 estimates.
func LoadStepEstimates(ctx context.Context, repoRoot string) []StepEstimate {
	path, err := TelemetryPath(ctx, repoRoot)
	if err != nil {
		return nil
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	dropFirstLine := false
	if info.Size() > maxTelemetryReadBytes {
		if _, err := f.Seek(info.Size()-maxTelemetryReadBytes, io.SeekStart); err != nil {
			return nil
		}
		dropFirstLine = true
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxTelemetryReadBytes))
	if err != nil {
		return nil
	}
	lines := strings.Split(string(raw), "\n")
	if dropFirstLine && len(lines) > 1 {
		lines = lines[1:]
	}
	return aggregateStepEstimates(lines)
}

func aggregateStepEstimates(lines []string) []StepEstimate {
	type bucket struct {
		durations []int64
		tokens    []int64
		outTokens []int64
		human     bool
	}
	buckets := map[string]*bucket{}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec StepRecord
		if json.Unmarshal([]byte(line), &rec) != nil || strings.TrimSpace(rec.Stage) == "" {
			continue
		}
		b, ok := buckets[rec.Stage]
		if !ok {
			b = &bucket{}
			buckets[rec.Stage] = b
		}
		if rec.DurationMS > 0 {
			b.durations = append(b.durations, rec.DurationMS)
		}
		if rec.Tokens > 0 {
			b.tokens = append(b.tokens, rec.Tokens)
		}
		if rec.OutputTokensEst > 0 {
			b.outTokens = append(b.outTokens, rec.OutputTokensEst)
		}
		if rec.HumanRequired {
			b.human = true
		}
	}
	if len(buckets) == 0 {
		return nil
	}
	out := make([]StepEstimate, 0, len(buckets))
	for stage, b := range buckets {
		out = append(out, StepEstimate{
			Stage:              stage,
			P50MS:              medianInt64(b.durations),
			P50Tokens:          medianInt64(b.tokens),
			P50OutputTokensEst: medianInt64(b.outTokens),
			HumanRequired:      b.human,
			Runs:               len(b.durations),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Stage < out[j].Stage })
	return out
}

func medianInt64(vals []int64) int64 {
	if len(vals) == 0 {
		return 0
	}
	sort.Slice(vals, func(i, j int) bool { return vals[i] < vals[j] })
	return vals[len(vals)/2]
}
