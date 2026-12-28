package epic

import (
	"strings"
	"testing"
)

func TestEpicQueueOrderingConsistencyAndEvidence(t *testing.T) {
	t.Setenv("RTAM_HOME", t.TempDir())
	ep, _, err := Create("multi-tenant", "Multi-tenant billing", []string{"svc-billing", "svc-orders", "web-app"})
	if err != nil {
		t.Fatal(err)
	}
	if err := ep.AddMilestone(Milestone{ID: "M1", Title: "Additive schema", Repo: "svc-billing"}); err != nil {
		t.Fatal(err)
	}
	if err := ep.AddMilestone(Milestone{ID: "M2", Title: "Consumer updates", Repo: "svc-orders", DependsOn: []string{"M1"}}); err != nil {
		t.Fatal(err)
	}
	if err := ep.AddMilestone(Milestone{ID: "M3", Title: "Web UI", Repo: "web-app", DependsOn: []string{"M2"}}); err != nil {
		t.Fatal(err)
	}
	if issues := ep.CheckConsistency(); len(issues) != 0 {
		t.Fatalf("expected clean epic consistency, got %v", issues)
	}
	if next := ep.NextRunnable(); next == nil || next.ID != "M1" {
		t.Fatalf("expected M1 next, got %+v", next)
	}
	if err := ep.Complete("M1", "run-1", "abc1234", "/tmp/pr-evidence.md"); err != nil {
		t.Fatal(err)
	}
	if _, err := Save(ep); err != nil {
		t.Fatal(err)
	}
	reloaded, err := Load(ep.EpicID)
	if err != nil {
		t.Fatal(err)
	}
	if next := reloaded.NextRunnable(); next == nil || next.ID != "M2" {
		t.Fatalf("expected M2 next after reload, got %+v", next)
	}
	md := reloaded.RenderEvidenceMarkdown()
	if !strings.Contains(md, "abc1234") || !strings.Contains(md, "svc-billing") {
		t.Fatalf("unexpected epic evidence markdown:\n%s", md)
	}

	// Cycle detection catches bad dependency graphs.
	bad, _, _ := Create("cycle", "bad", []string{"a"})
	_ = bad.AddMilestone(Milestone{ID: "A", Title: "A", Repo: "a", DependsOn: []string{"B"}})
	_ = bad.AddMilestone(Milestone{ID: "B", Title: "B", Repo: "a", DependsOn: []string{"A"}})
	if issues := bad.CheckConsistency(); len(issues) == 0 {
		t.Fatal("expected cycle error")
	}

	// Missing contract detection for absolute local repo paths.
	repoDir := t.TempDir()
	contractEpic, _, _ := Create("contracts", "contracts", []string{repoDir})
	_ = contractEpic.AddMilestone(Milestone{ID: "C1", Title: "API", Repo: repoDir, Contracts: []string{"api/openapi.yaml"}})
	if issues := contractEpic.CheckConsistency(); len(issues) == 0 || !strings.Contains(issues[0], "contract missing") {
		t.Fatalf("expected missing contract issue, got %v", issues)
	}
}
