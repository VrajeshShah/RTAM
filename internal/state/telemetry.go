package state

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// TelemetryRecord captures per-run metrics appended to ~/.rtam/projects/<project_id>/telemetry/telemetry.jsonl.
type TelemetryRecord struct {
	RunID             string         `json:"run_id"`
	RepoID            string         `json:"repo_id"`
	CommitSHA         string         `json:"commit_sha"`
	Tier              int            `json:"tier"`
	FastGateAttempts  int            `json:"fast_gate_attempts"`
	FullGateAttempts  int            `json:"full_gate_attempts"`
	ConvergenceRounds int            `json:"convergence_rounds"`
	BlockersCount     int            `json:"blockers_count"`
	NITsCount         int            `json:"nits_count"`
	BreakGlass        bool           `json:"break_glass"`
	Outcome           string         `json:"outcome"`
	QualityMetrics    map[string]any `json:"quality_metrics,omitempty"`
	RecordedAt        string         `json:"recorded_at"`
}

// EmitTelemetry appends a deduplicated telemetry record to ~/.rtam/projects/<project_id>/telemetry/telemetry.jsonl.
func EmitTelemetry(rtamHome string, rec TelemetryRecord) error {
	if rec.RecordedAt == "" {
		rec.RecordedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if err := os.MkdirAll(rtamHome, DirPerm); err != nil {
		return err
	}
	lockPath := filepath.Join(rtamHome, "telemetry.lock")
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, FilePerm)
	if err != nil {
		return err
	}
	defer func() { _ = lf.Close() }()
	if err := acquireFileLock(lf, false); err != nil {
		return err
	}
	defer func() { _ = releaseFileLock(lf) }()

	p := filepath.Join(rtamHome, "telemetry.jsonl")
	if exists, err := telemetryHasRunID(p, rec.RunID); err == nil && exists {
		return nil
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, FilePerm)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Write(line); err != nil {
		return err
	}
	return f.Sync()
}

func telemetryHasRunID(path, runID string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var row struct {
			RunID string `json:"run_id"`
		}
		if err := json.Unmarshal(sc.Bytes(), &row); err == nil && row.RunID == runID {
			return true, nil
		}
	}
	return false, sc.Err()
}
