package epic

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEpicListResolveAndBindActiveRun(t *testing.T) {
	t.Setenv("RTAM_HOME", t.TempDir())
	if empty, err := List(); err != nil || len(empty) != 0 {
		t.Fatalf("expected empty list before creating epics, got %+v %v", empty, err)
	}
	if _, err := Resolve(""); err == nil {
		t.Fatal("expected error for empty Resolve key")
	}
	ep, _, err := Create("auth-refresh", "Refresh Auth Flow", []string{"/tmp/repo"})
	if err != nil {
		t.Fatal(err)
	}
	if err := ep.AddMilestone(Milestone{ID: "M1", Title: "Token helper", Repo: "/tmp/repo"}); err != nil {
		t.Fatal(err)
	}
	if err := ep.SetActiveRun("NOPE", "run-123"); err == nil {
		t.Fatal("expected error binding unknown milestone")
	}
	if err := ep.SetActiveRun("M1", "   "); err == nil {
		t.Fatal("expected error binding empty run_id")
	}
	if err := ep.SetActiveRun("M1", "run-123"); err != nil {
		t.Fatal(err)
	}
	if _, err := Save(ep); err != nil {
		t.Fatal(err)
	}

	got, err := Resolve("auth-refresh")
	if err != nil || got.EpicID != ep.EpicID {
		t.Fatalf("expected Resolve by slug to find %s, got %+v %v", ep.EpicID, got, err)
	}
	if _, err := Resolve("does-not-exist"); err == nil {
		t.Fatal("expected error for unknown epic")
	}

	items, err := List()
	if err != nil || len(items) != 1 {
		t.Fatalf("expected 1 listed epic, got %+v %v", items, err)
	}
	if items[0].Slug != "auth-refresh" || items[0].Title != "Refresh Auth Flow" ||
		items[0].Done != 0 || items[0].Total != 1 || items[0].ActiveRunID != "run-123" {
		t.Fatalf("unexpected epic summary: %+v", items[0])
	}
	// Add a second epic with a completed milestone and a runnable milestone to exercise sorting & Done/NextID.
	ep2, _, err := Create("queue-two", "Queue Two", []string{"/tmp/repo"})
	if err != nil {
		t.Fatal(err)
	}
	if err := ep2.AddMilestone(Milestone{ID: "M1", Title: "Done step", Repo: "/tmp/repo", Status: "COMPLETED"}); err != nil {
		t.Fatal(err)
	}
	if err := ep2.AddMilestone(Milestone{ID: "M2", Title: "Next step", Repo: "/tmp/repo"}); err != nil {
		t.Fatal(err)
	}
	if _, err := Save(ep2); err != nil {
		t.Fatal(err)
	}
	// Non-dir file under epics root is ignored cleanly.
	root, err := EpicsRoot()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "stray.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "broken-epic"), 0o700); err != nil {
		t.Fatal(err)
	}
	items2, err := List()
	if err != nil || len(items2) != 2 {
		t.Fatalf("expected 2 listed epics, got %+v %v", items2, err)
	}
	found := false
	for _, it := range items2 {
		if it.Slug == "queue-two" && it.Done == 1 && it.Total == 2 && it.NextID == "M2" {
			found = true
		}
	}
	if err := ep2.SetActiveRun("M1", "run-reg"); err == nil {
		t.Fatal("expected error overwriting COMPLETED milestone")
	}
	if !found {
		t.Fatalf("expected queue-two with Done=1 Total=2 NextID=M2, got %+v", items2)
	}
}
