package state

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestEventsLedgerCrashRecoveryAndLocking(t *testing.T) {
	t.Setenv("RTAM_HOME", t.TempDir())
	repoRoot := t.TempDir()

	store, err := OpenRunStore(repoRoot, "20261213-abcd")
	if err != nil {
		t.Fatal(err)
	}

	unlock, err := store.Lock(false)
	if err != nil {
		t.Fatal(err)
	}

	// Non-blocking lock while held must fail cleanly.
	if _, lerr := store.Lock(true); lerr == nil {
		t.Fatal("expected non-blocking lock to fail while held")
	}

	_, err = store.AppendEvent("RUN_STARTED", map[string]any{
		"schema_version":  1,
		"run_id":          "20261213-abcd",
		"repo_id":         store.RepoID,
		"base_sha":        "1234567",
		"service_rel_dir": ".",
		"slug":            "demo",
		"status":          "RUNNING",
		"tier":            1,
		"architect":       "PENDING",
		"verify_fast":     "PENDING",
		"verify_full":     "PENDING",
		"audit":           "PENDING",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.AppendEvent("STATE_PATCH", map[string]any{"architect": "GREEN"})
	if err != nil {
		t.Fatal(err)
	}
	unlock()

	// Simulate mid-write crash leaving a truncated final line in events.jsonl.
	eventsPath := filepath.Join(store.RunDir, "events.jsonl")
	f, err := os.OpenFile(eventsPath, os.O_WRONLY|os.O_APPEND, FilePerm)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"seq":3,"prev_hash":"corrupt_partial`)
	_ = f.Close()

	st, evs, err := store.LoadOrRecover()
	if err != nil {
		t.Fatalf("expected truncated tail recovery to succeed, got %v", err)
	}
	if len(evs) != 2 || st.Architect != "GREEN" {
		t.Fatalf("unexpected replayed state: events=%d architect=%s", len(evs), st.Architect)
	}

	// Corrupt an earlier complete record -> must fail closed with STATE_LEDGER_CORRUPTED.
	raw, err := os.ReadFile(eventsPath)
	if err != nil {
		t.Fatal(err)
	}
	raw[2] = 'X'
	_ = os.WriteFile(eventsPath, raw, FilePerm)
	if _, _, err := store.LoadOrRecover(); !errors.Is(err, ErrStateLedgerCorrupted) {
		t.Fatalf("expected ErrStateLedgerCorrupted, got %v", err)
	}
}
