package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

// EvidenceDoc matches schemas/evidence.schema.json (v1).
type EvidenceDoc struct {
	SchemaVersion           int                          `json:"schema_version"`
	Authority               string                       `json:"authority"`
	RunID                   string                       `json:"run_id,omitempty"`
	CommitSHA               string                       `json:"commit_sha"`
	BaseSHA                 string                       `json:"base_sha"`
	RTAMVersion             string                       `json:"rtam_version"`
	GateImageDigest         string                       `json:"gate_image_digest,omitempty"`
	PolicyDigest            string                       `json:"policy_digest,omitempty"`
	GreenManifest           string                       `json:"green_manifest,omitempty"`
	Tier                    int                          `json:"tier"`
	BreakGlass              bool                         `json:"break_glass,omitempty"`
	BreakGlassIncident      string                       `json:"break_glass_incident,omitempty"`
	BreakGlassReason        string                       `json:"break_glass_reason,omitempty"`
	ApprovedBreakingWaivers []state.BreakingWaiver       `json:"approved_breaking_waivers,omitempty"`
	ApprovedApprovals       []state.ApprovalRequest      `json:"approved_approvals,omitempty"`
	ExpandedScope           []state.ExpandedScopeEntry   `json:"expanded_scope,omitempty"`
	VerifiedFiles           []string                     `json:"verified_files,omitempty"`
	GateResults             map[string]string            `json:"gate_results"`
	QualityMetrics          map[string]any               `json:"quality_metrics,omitempty"`
	MutationResult          map[string]any               `json:"mutation_result,omitempty"`
	AIAttestations          []map[string]any             `json:"ai_attestations,omitempty"`
	NITs                    []state.FingerprintedFinding `json:"nits,omitempty"`
	GeneratedAt             string                       `json:"generated_at"`
}

// EvidenceInput bundles inputs for BuildEvidence.
type EvidenceInput struct {
	State           *state.RunState
	Authority       string
	CommitSHA       string
	RTAMVersion     string
	GateImageDigest string
	RunDir          string
	BreakGlass      bool
	BGIncident      string
	BGReason        string
}

// BuildEvidence constructs and schema-validates an EvidenceDoc.
func BuildEvidence(in EvidenceInput) (*EvidenceDoc, error) {
	st := in.State
	gateResults := map[string]string{}
	for k, v := range st.GateResults {
		gateResults[k] = v
	}
	if len(gateResults) == 0 {
		gateResults["verify_fast"] = mapStatus(st.VerifyFast)
		gateResults["verify_full"] = mapStatus(st.VerifyFull)
		gateResults["audit"] = mapStatus(st.Audit)
	}

	attestations := buildAIAttestations(st, in.RunDir)

	rtamVer := strings.TrimSpace(in.RTAMVersion)
	if rtamVer == "" {
		rtamVer = strings.TrimSpace(RTAMVersion)
	}
	if rtamVer == "" {
		rtamVer = "dev"
	}

	ev := &EvidenceDoc{
		SchemaVersion:           1,
		Authority:               in.Authority,
		RunID:                   st.RunID,
		CommitSHA:               in.CommitSHA,
		BaseSHA:                 st.BaseSHA,
		RTAMVersion:             rtamVer,
		GateImageDigest:         in.GateImageDigest,
		PolicyDigest:            st.PolicyManifestDigest,
		GreenManifest:           st.GreenManifest,
		Tier:                    st.Tier,
		BreakGlass:              in.BreakGlass,
		BreakGlassIncident:      in.BGIncident,
		BreakGlassReason:        in.BGReason,
		ApprovedBreakingWaivers: st.ApprovedBreakingWaivers,
		ApprovedApprovals:       st.ApprovedApprovals,
		ExpandedScope:           st.ExpandedScope,
		VerifiedFiles:           st.VerifiedFiles,
		GateResults:             gateResults,
		QualityMetrics:          st.QualityMetrics,
		MutationResult:          st.MutationResult,
		AIAttestations:          attestations,
		NITs:                    st.LoggedNITs,
		GeneratedAt:             time.Now().UTC().Format(time.RFC3339),
	}
	if err := config.ValidateValue("evidence.schema.json", ev); err != nil {
		return nil, err
	}
	return ev, nil
}

func buildAIAttestations(st *state.RunState, runDir string) []map[string]any {
	var out []map[string]any
	if st.Architect == "GREEN" {
		att := map[string]any{"stage": "architect", "status": "GREEN"}
		if st.IntentConfirmedBy != "" {
			att["intent_confirmed_by"] = st.IntentConfirmedBy
		}
		if h := fileSHA256Hex(runDir, "impact-map.json"); h != "" {
			att["impact_map_hash"] = h
		}
		if h := fileSHA256Hex(runDir, "intent-confirmation.json"); h != "" {
			att["intent_confirmation_hash"] = h
		}
		out = append(out, att)
	}
	if st.Audit == "GREEN" {
		att := map[string]any{"stage": "audit", "status": "GREEN"}
		if h := fileSHA256Hex(runDir, "spec-verdict.json"); h != "" {
			att["spec_verdict_hash"] = h
		}
		if h := fileSHA256Hex(runDir, "security-verdict.json"); h != "" {
			att["security_verdict_hash"] = h
		}
		out = append(out, att)
	}
	return out
}

func fileSHA256Hex(dir, name string) string {
	if strings.TrimSpace(dir) == "" {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func escapeMDCell(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", `\|`)
	return s
}

func renderGovernanceTables(b *strings.Builder, ev *EvidenceDoc) {
	var humanApprovals []state.ApprovalRequest
	for _, a := range ev.ApprovedApprovals {
		if a.Actor != "auto_local_deps" {
			humanApprovals = append(humanApprovals, a)
		}
	}
	if len(humanApprovals) > 0 {
		b.WriteString("\n## Human Approvals\n\n| ID | Scope | Risk | Reason | Actor |\n| :--- | :--- | :--- | :--- | :--- |\n")
		for _, a := range humanApprovals {
			fmt.Fprintf(b, "| `%s` | `%s` | `%s` | %s | `%s` |\n", escapeMDCell(a.ApprovalID), escapeMDCell(a.Scope), escapeMDCell(a.Risk), escapeMDCell(a.Reason), escapeMDCell(a.Actor))
		}
	}
	if len(ev.ApprovedBreakingWaivers) > 0 {
		b.WriteString("\n## Approved Breaking Changes\n\n| Scope | File | Fingerprint | Reason | Actor |\n| :--- | :--- | :--- | :--- | :--- |\n")
		for _, w := range ev.ApprovedBreakingWaivers {
			fmt.Fprintf(b, "| `%s` | `%s` | `%s` | %s | `%s` |\n", escapeMDCell(w.Scope), escapeMDCell(w.FilePath), escapeMDCell(w.Fingerprint), escapeMDCell(w.Reason), escapeMDCell(w.Actor))
		}
	}
	if len(ev.ExpandedScope) > 0 {
		b.WriteString("\n## Expanded Scope\n\n| Files | Reason | Added At |\n| :--- | :--- | :--- |\n")
		for _, sc := range ev.ExpandedScope {
			fmt.Fprintf(b, "| `%s` | %s | `%s` |\n", escapeMDCell(strings.Join(sc.Files, ", ")), escapeMDCell(sc.Reason), escapeMDCell(sc.AddedAt))
		}
	}
}

// RenderPREvidenceMarkdown renders a deterministic pr-evidence.md summary.
func RenderPREvidenceMarkdown(ev *EvidenceDoc, impactMapRaw []byte) string {
	var b strings.Builder
	b.WriteString("# RTAM Verification Evidence\n\n")
	fmt.Fprintf(&b, "- **Authority:** `%s`\n", ev.Authority)
	fmt.Fprintf(&b, "- **Run ID:** `%s`\n", ev.RunID)
	fmt.Fprintf(&b, "- **Base SHA:** `%s`\n", ev.BaseSHA)
	fmt.Fprintf(&b, "- **Commit SHA:** `%s`\n", ev.CommitSHA)
	fmt.Fprintf(&b, "- **Effective Tier:** `Tier %d`\n", ev.Tier)
	if ev.GreenManifest != "" {
		fmt.Fprintf(&b, "- **Canonical Manifest:** `%s`\n", ev.GreenManifest)
	}
	if ev.BreakGlass {
		fmt.Fprintf(&b, "- **Break-Glass Incident:** `%s` (%s)\n", escapeMDCell(ev.BreakGlassIncident), escapeMDCell(ev.BreakGlassReason))
	}
	renderGovernanceTables(&b, ev)
	renderAutoDecisions(&b, ev, impactMapRaw)

	b.WriteString("\n## Gate Results\n\n| Gate | Status |\n| :--- | :--- |\n")
	keys := make([]string, 0, len(ev.GateResults))
	for k := range ev.GateResults {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "| %s | `%s` |\n", escapeMDCell(k), escapeMDCell(ev.GateResults[k]))
	}

	if len(impactMapRaw) > 0 {
		var im struct {
			Criteria []struct {
				Given string `json:"given"`
				When  string `json:"when"`
				Then  string `json:"then"`
			} `json:"behavioral_acceptance_criteria"`
		}
		if json.Unmarshal(impactMapRaw, &im) == nil && len(im.Criteria) > 0 {
			b.WriteString("\n## Acceptance Criteria\n\n")
			for i, c := range im.Criteria {
				fmt.Fprintf(&b, "%d. **Given** %s, **When** %s, **Then** %s\n", i+1, escapeMDCell(c.Given), escapeMDCell(c.When), escapeMDCell(c.Then))
			}
		}
	}

	if len(ev.NITs) > 0 {
		b.WriteString("\n## Logged NITs (Non-Blocking)\n\n")
		for _, n := range ev.NITs {
			fmt.Fprintf(&b, "- `%s:%d` — %s\n", escapeMDCell(n.File), n.Line, escapeMDCell(n.InvariantOrExploit))
		}
	}

	return b.String()
}

func renderAutoDecisions(b *strings.Builder, ev *EvidenceDoc, impactMapRaw []byte) {
	var notes []string
	for _, att := range ev.AIAttestations {
		if by, _ := att["intent_confirmed_by"].(string); by == "auto_safe_tier1" {
			goal := extractImpactMapGoal(impactMapRaw)
			if goal != "" {
				notes = append(notes, fmt.Sprintf("`auto_safe_tier1`: intent auto-confirmed (goal: %s)", escapeMDCell(goal)))
			} else {
				notes = append(notes, "`auto_safe_tier1`: intent auto-confirmed")
			}
		}
	}
	for _, ap := range ev.ApprovedApprovals {
		if ap.Actor == "auto_local_deps" {
			notes = append(notes, fmt.Sprintf("`AUTO_APPROVED_LOCAL_DEPS`: `%s` (%s)", escapeMDCell(ap.ApprovalID), escapeMDCell(ap.Reason)))
		}
	}
	if tuning, ok := ev.QualityMetrics["local_tuning"].(string); ok && strings.TrimSpace(tuning) != "" {
		notes = append(notes, fmt.Sprintf("`local_tuning`: %s", escapeMDCell(tuning)))
	}
	if skips, ok := ev.QualityMetrics["auto_lane_skips"].(string); ok && strings.TrimSpace(skips) != "" {
		notes = append(notes, fmt.Sprintf("`LANE_PLAN`: %s", escapeMDCell(skips)))
	}
	if len(notes) == 0 {
		return
	}
	b.WriteString("\n## Auto-Decisions\n\n")
	for _, n := range notes {
		fmt.Fprintf(b, "- %s\n", n)
	}
}

func extractImpactMapGoal(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var im struct {
		IntentEcho struct {
			Goal string `json:"goal"`
		} `json:"intent_echo"`
	}
	if json.Unmarshal(raw, &im) != nil {
		return ""
	}
	return strings.TrimSpace(im.IntentEcho.Goal)
}

func mapStatus(s string) string {
	switch s {
	case "GREEN":
		return "PASS"
	case "FAILED":
		return "FAIL"
	default:
		return "UNVERIFIED"
	}
}
