package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/rtam-dev/rtam/internal/state"
)

// BreakGlassInfo captures parsed Rtam-Break-Glass commit trailers for CI verification.
type BreakGlassInfo struct {
	Active     bool   `json:"active"`
	IncidentID string `json:"incident_id,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// ParseBreakGlassTrailers inspects git commit messages in baseSHA..headSHA (or headSHA) for break-glass trailers.
func ParseBreakGlassTrailers(ctx context.Context, repoRoot, baseSHA, headSHA string) (*BreakGlassInfo, error) {
	revRange := headSHA
	if baseSHA != "" && baseSHA != headSHA {
		revRange = baseSHA + ".." + headSHA
	} else {
		revRange = headSHA + "^!"
	}
	gc := &state.GitClient{RepoRoot: repoRoot}
	outStr, err := gc.LogMessages(ctx, revRange)
	if err != nil {
		return nil, fmt.Errorf("read git trailers: %w", err)
	}

	info := &BreakGlassInfo{}
	for _, line := range strings.Split(outStr, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "Rtam-Break-Glass:") {
			info.Active = true
			info.IncidentID = strings.TrimSpace(strings.TrimPrefix(trim, "Rtam-Break-Glass:"))
		} else if strings.HasPrefix(trim, "Rtam-Break-Glass-Reason:") {
			info.Reason = strings.TrimSpace(strings.TrimPrefix(trim, "Rtam-Break-Glass-Reason:"))
		}
	}
	if info.Active && (info.IncidentID == "" || info.Reason == "") {
		return nil, fmt.Errorf("INVALID_BREAK_GLASS_TRAILER: both Rtam-Break-Glass and Rtam-Break-Glass-Reason are required")
	}
	return info, nil
}

// NotifyBreakGlassWebhook posts an optional audit payload when CI detects a break-glass commit.
func NotifyBreakGlassWebhook(ctx context.Context, webhookURL string, commitSHA string, info *BreakGlassInfo) error {
	if strings.TrimSpace(webhookURL) == "" || info == nil || !info.Active {
		return nil
	}
	payload, err := json.Marshal(map[string]any{
		"event":       "rtam.break_glass",
		"commit_sha":  commitSHA,
		"incident_id": info.IncidentID,
		"reason":      info.Reason,
		"timestamp":   time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhookURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("break-glass webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}
