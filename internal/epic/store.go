package epic

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/rtam-dev/rtam/internal/config"
)

// Milestone represents one ordered, independently shippable unit of work inside an epic.
type Milestone struct {
	ID           string   `json:"id"`
	Title        string   `json:"title"`
	Repo         string   `json:"repo"`
	ServiceDir   string   `json:"service_dir,omitempty"`
	DependsOn    []string `json:"depends_on,omitempty"`
	Contracts    []string `json:"contracts,omitempty"`
	Status       string   `json:"status"` // PENDING | RUNNING | NEEDS_APPROVAL | COMPLETED | BLOCKED
	RunID        string   `json:"run_id,omitempty"`
	CommitSHA    string   `json:"commit_sha,omitempty"`
	EvidenceFile string   `json:"evidence_file,omitempty"`
	Notes        string   `json:"notes,omitempty"`
	UpdatedAt    string   `json:"updated_at,omitempty"`
}

// Epic stores durable cross-repo / multi-milestone orchestration state under ~/.rtam/epics/<epic_id>/epic.json.
// Single-repo RTAM runs never read or write this directory (0 ms overhead).
type Epic struct {
	SchemaVersion int         `json:"schema_version"`
	EpicID        string      `json:"epic_id"`
	Slug          string      `json:"slug"`
	Title         string      `json:"title,omitempty"`
	Repos         []string    `json:"repos"`
	Milestones    []Milestone `json:"milestones"`
	CreatedAt     string      `json:"created_at"`
	UpdatedAt     string      `json:"updated_at"`
}

func EpicsRoot() (string, error) {
	home, err := config.RTAMHome()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "epics"), nil
}

func EpicDir(epicID string) (string, error) {
	id := strings.TrimSpace(epicID)
	if id == "" || id == "." || id == ".." || strings.ContainsAny(id, "/\\") {
		return "", fmt.Errorf("invalid epic id %q", epicID)
	}
	root, err := EpicsRoot()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, id), nil
}

func NewEpicID(slug string) string {
	var b [2]byte
	_, _ = rand.Read(b[:])
	clean := strings.ToLower(strings.TrimSpace(slug))
	var out strings.Builder
	for _, r := range clean {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			out.WriteRune(r)
		} else {
			out.WriteByte('-')
		}
	}
	s := strings.Trim(out.String(), "-")
	if s == "" {
		s = "epic"
	}
	return fmt.Sprintf("%s-%s-%s", time.Now().UTC().Format("20060102"), s, hex.EncodeToString(b[:]))
}

// Create initializes a new durable epic JSON file.
func Create(slug, title string, repos []string) (*Epic, string, error) {
	if strings.TrimSpace(slug) == "" {
		return nil, "", errors.New("epic slug is required")
	}
	now := time.Now().UTC().Format(time.RFC3339)
	ep := &Epic{
		SchemaVersion: 1,
		EpicID:        NewEpicID(slug),
		Slug:          slug,
		Title:         strings.TrimSpace(title),
		Repos:         repos,
		Milestones:    []Milestone{},
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	path, err := Save(ep)
	if err != nil {
		return nil, "", err
	}
	return ep, path, nil
}

// Load reads ~/.rtam/epics/<epic_id>/epic.json.
func Load(epicID string) (*Epic, error) {
	dir, err := EpicDir(epicID)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(dir, "epic.json"))
	if err != nil {
		return nil, err
	}
	var ep Epic
	if err := json.Unmarshal(raw, &ep); err != nil {
		return nil, err
	}
	return &ep, nil
}

// Save atomically persists epic.json with 0600 permissions.
func Save(ep *Epic) (string, error) {
	dir, err := EpicDir(ep.EpicID)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	ep.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	data, err := json.MarshalIndent(ep, "", "  ")
	if err != nil {
		return "", err
	}
	target := filepath.Join(dir, "epic.json")
	f, err := os.CreateTemp(dir, "epic-*.json.tmp")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return target, nil
}

// AddMilestone validates uniqueness and appends a milestone in PENDING state.
func (ep *Epic) AddMilestone(m Milestone) error {
	m.ID = strings.TrimSpace(m.ID)
	if m.ID == "" || strings.TrimSpace(m.Title) == "" || strings.TrimSpace(m.Repo) == "" {
		return errors.New("milestone requires id, title, and repo")
	}
	for _, cur := range ep.Milestones {
		if cur.ID == m.ID {
			return fmt.Errorf("duplicate milestone id %q", m.ID)
		}
	}
	if m.Status == "" {
		m.Status = "PENDING"
	}
	m.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	ep.Milestones = append(ep.Milestones, m)
	return nil
}

// NextRunnable returns the first PENDING milestone whose dependencies are all COMPLETED.
func (ep *Epic) NextRunnable() *Milestone {
	done := map[string]bool{}
	for _, m := range ep.Milestones {
		if m.Status == "COMPLETED" {
			done[m.ID] = true
		}
	}
	for i := range ep.Milestones {
		m := &ep.Milestones[i]
		if m.Status != "PENDING" {
			continue
		}
		ready := true
		for _, dep := range m.DependsOn {
			if !done[dep] {
				ready = false
				break
			}
		}
		if ready {
			return m
		}
	}
	return nil
}

// Summary is a compact restart-friendly overview of one epic for `rtam epic list`.
type Summary struct {
	EpicID      string   `json:"epic_id"`
	Slug        string   `json:"slug"`
	Title       string   `json:"title,omitempty"`
	Repos       []string `json:"repos"`
	Done        int      `json:"done"`
	Total       int      `json:"total"`
	ActiveRunID string   `json:"active_run_id,omitempty"`
	NextID      string   `json:"next_id,omitempty"`
	NextTitle   string   `json:"next_title,omitempty"`
	UpdatedAt   string   `json:"updated_at"`
}

// List returns summaries of all persisted epics sorted newest-first.
func List() ([]Summary, error) {
	root, err := EpicsRoot()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(root)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Summary
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		ep, lerr := Load(e.Name())
		if lerr != nil {
			continue
		}
		out = append(out, summarizeEpic(ep))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].UpdatedAt != out[j].UpdatedAt {
			return out[i].UpdatedAt > out[j].UpdatedAt
		}
		return out[i].EpicID > out[j].EpicID
	})
	return out, nil
}

func summarizeEpic(ep *Epic) Summary {
	s := Summary{
		EpicID:    ep.EpicID,
		Slug:      ep.Slug,
		Title:     ep.Title,
		Repos:     ep.Repos,
		Total:     len(ep.Milestones),
		UpdatedAt: ep.UpdatedAt,
	}
	for _, m := range ep.Milestones {
		if m.Status == "COMPLETED" {
			s.Done++
		}
		if s.ActiveRunID == "" && (m.Status == "RUNNING" || m.Status == "NEEDS_APPROVAL") && m.RunID != "" {
			s.ActiveRunID = m.RunID
		}
	}
	if next := ep.NextRunnable(); next != nil {
		s.NextID = next.ID
		s.NextTitle = next.Title
	}
	return s
}

// Resolve loads an epic by exact epic_id first, falling back to exact human-friendly slug (newest match).
func Resolve(idOrSlug string) (*Epic, error) {
	key := strings.TrimSpace(idOrSlug)
	if key == "" {
		return nil, errors.New("epic id or slug is required")
	}
	if ep, err := Load(key); err == nil {
		return ep, nil
	}
	list, err := List()
	if err != nil {
		return nil, err
	}
	for _, s := range list {
		if strings.EqualFold(s.Slug, key) {
			return Load(s.EpicID)
		}
	}
	return nil, fmt.Errorf("epic %q not found (run `rtam epic list`)", idOrSlug)
}

// SetActiveRun binds an active RTAM run_id to a milestone so restarts can resume it cleanly.
func (ep *Epic) SetActiveRun(id, runID string) error {
	rid := strings.TrimSpace(runID)
	if rid == "" {
		return errors.New("active run_id is required")
	}
	for i := range ep.Milestones {
		if ep.Milestones[i].ID == id {
			if ep.Milestones[i].Status == "COMPLETED" {
				return fmt.Errorf("milestone %q is already COMPLETED", id)
			}
			ep.Milestones[i].Status = "RUNNING"
			ep.Milestones[i].RunID = rid
			ep.Milestones[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			return nil
		}
	}
	return fmt.Errorf("milestone %q not found in epic %s", id, ep.EpicID)
}

// Complete marks a milestone COMPLETED with its verified run ID, commit SHA, and evidence path.
func (ep *Epic) Complete(id, runID, commitSHA, evidenceFile string) error {
	for i := range ep.Milestones {
		if ep.Milestones[i].ID == id {
			ep.Milestones[i].Status = "COMPLETED"
			if runID != "" {
				ep.Milestones[i].RunID = runID
			}
			if commitSHA != "" {
				ep.Milestones[i].CommitSHA = commitSHA
			}
			if evidenceFile != "" {
				ep.Milestones[i].EvidenceFile = evidenceFile
			}
			ep.Milestones[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			return nil
		}
	}
	return fmt.Errorf("milestone %q not found in epic %s", id, ep.EpicID)
}

// CheckConsistency verifies dependency integrity (no missing deps or cycles) and checks that
// every declared repo path exists when absolute/local.
func (ep *Epic) CheckConsistency() []string {
	var issues []string
	byID := map[string]Milestone{}
	for _, m := range ep.Milestones {
		byID[m.ID] = m
	}
	for _, m := range ep.Milestones {
		for _, dep := range m.DependsOn {
			if _, ok := byID[dep]; !ok {
				issues = append(issues, fmt.Sprintf("milestone %s depends on unknown milestone %s", m.ID, dep))
			}
		}
	}
	if hasCycle(ep.Milestones) {
		issues = append(issues, "epic milestone dependency graph contains a cycle")
	}
	for _, r := range ep.Repos {
		if filepath.IsAbs(r) {
			if info, err := os.Stat(r); err != nil || !info.IsDir() {
				issues = append(issues, fmt.Sprintf("epic repo path missing: %s", r))
			}
		}
	}
	issues = append(issues, checkContractPaths(ep.Milestones)...)
	return issues
}

func checkContractPaths(ms []Milestone) []string {
	var issues []string
	for _, m := range ms {
		if !filepath.IsAbs(m.Repo) {
			continue
		}
		for _, rel := range m.Contracts {
			target := rel
			if !filepath.IsAbs(target) {
				target = filepath.Join(m.Repo, rel)
			}
			if _, err := os.Stat(target); err != nil {
				issues = append(issues, fmt.Sprintf("milestone %s contract missing: %s", m.ID, target))
			}
		}
	}
	return issues
}

func hasCycle(ms []Milestone) bool {
	adj := map[string][]string{}
	for _, m := range ms {
		adj[m.ID] = m.DependsOn
	}
	state := map[string]int{} // 0=unvisited, 1=visiting, 2=done
	var dfs func(string) bool
	dfs = func(id string) bool {
		if state[id] == 1 {
			return true
		}
		if state[id] == 2 {
			return false
		}
		state[id] = 1
		for _, dep := range adj[id] {
			if dfs(dep) {
				return true
			}
		}
		state[id] = 2
		return false
	}
	for _, m := range ms {
		if dfs(m.ID) {
			return true
		}
	}
	return false
}

// RenderEvidenceMarkdown emits one combined cross-repo rollout report.
func (ep *Epic) RenderEvidenceMarkdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# RTAM Epic Evidence: %s\n\n", ep.EpicID)
	if ep.Title != "" {
		fmt.Fprintf(&b, "- **Title:** %s\n", ep.Title)
	}
	fmt.Fprintf(&b, "- **Slug:** `%s`\n", ep.Slug)
	fmt.Fprintf(&b, "- **Repos:** %s\n\n", strings.Join(ep.Repos, ", "))
	b.WriteString("| Milestone | Repo | Status | Run ID | Commit | Evidence |\n| :--- | :--- | :--- | :--- | :--- | :--- |\n")
	for _, m := range ep.Milestones {
		fmt.Fprintf(&b, "| `%s` %s | `%s` | `%s` | `%s` | `%s` | `%s` |\n",
			m.ID, m.Title, m.Repo, m.Status, m.RunID, m.CommitSHA, m.EvidenceFile)
	}
	return b.String()
}
