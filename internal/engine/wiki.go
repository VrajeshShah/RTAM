package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

const (
	WikiMaxIndexBytes = 2048
	WikiMaxIndexLines = 50
	WikiMaxEntryWords = 300
)

var wikiCitationRe = regexp.MustCompile("`([A-Za-z0-9_./-]+\\.[A-Za-z0-9]+)(?::[0-9]+)?`")

// WikiDir returns the stable project ID and ~/.rtam/projects/<project_id>/wiki path for repoRoot.
func WikiDir(ctx context.Context, repoRoot string) (string, string, error) {
	id, projDir, err := config.ProjectDir(ctx, repoRoot)
	if err != nil {
		return "", "", err
	}
	return id, filepath.Join(projDir, "wiki"), nil
}

// ReadWikiIndex returns the compact index.md content (or empty string if none exists yet).
func ReadWikiIndex(ctx context.Context, repoRoot string) (string, string, error) {
	id, dir, err := WikiDir(ctx, repoRoot)
	if err != nil {
		return "", "", err
	}
	raw, err := os.ReadFile(filepath.Join(dir, "index.md"))
	if os.IsNotExist(err) {
		return id, "", nil
	}
	if err != nil {
		return id, "", err
	}
	return id, string(raw), nil
}

// AddWikiEntry appends a concise, cited note to ~/.rtam/projects/<project_id>/wiki/ while enforcing
// strict index byte/line caps and entry word caps so wiki context never bloats future runs.
func AddWikiEntry(ctx context.Context, repoRoot, topic, title, body string, citations []string) (string, error) {
	title = strings.TrimSpace(title)
	body = strings.TrimSpace(body)
	if title == "" || body == "" {
		return "", fmt.Errorf("wiki entry requires non-empty title and body")
	}
	if words := len(strings.Fields(body)); words > WikiMaxEntryWords {
		return "", fmt.Errorf("wiki entry exceeds %d word cap (got %d words); keep notes concise", WikiMaxEntryWords, words)
	}
	_, dir, err := WikiDir(ctx, repoRoot)
	if err != nil {
		return "", err
	}
	notesDir := filepath.Join(dir, "notes")
	if err := os.MkdirAll(notesDir, state.DirPerm); err != nil {
		return "", err
	}
	slug := wikiSlug(topic)
	if slug == "" {
		slug = wikiSlug(title)
	}
	notePath := filepath.Join(notesDir, slug+".md")
	entry := formatWikiNote(title, body, citations)
	if err := appendWikiFile(notePath, entry); err != nil {
		return "", err
	}
	if err := updateWikiIndex(filepath.Join(dir, "index.md"), slug, title); err != nil {
		return "", err
	}
	logLine := fmt.Sprintf("%s | %s | %s\n", time.Now().UTC().Format(time.RFC3339), slug, title)
	if err := appendWikiFile(filepath.Join(dir, "log.md"), logLine); err != nil {
		return "", err
	}
	return notePath, nil
}

func formatWikiNote(title, body string, citations []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## %s\n\n%s\n", title, body)
	if len(citations) > 0 {
		b.WriteString("\nCitations: ")
		for i, c := range citations {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "`%s`", strings.TrimSpace(c))
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")
	return b.String()
}

func updateWikiIndex(indexPath, slug, title string) error {
	existing, err := os.ReadFile(indexPath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	line := fmt.Sprintf("- [%s](notes/%s.md)", title, slug)
	txt := string(existing)
	if strings.Contains(txt, line) {
		return nil
	}
	next := txt
	if next != "" && !strings.HasSuffix(next, "\n") {
		next += "\n"
	}
	next += line + "\n"
	if len(next) > WikiMaxIndexBytes {
		return fmt.Errorf("wiki index.md exceeds %d byte cap; prune or merge old entries first", WikiMaxIndexBytes)
	}
	if len(strings.Split(strings.TrimRight(next, "\n"), "\n")) > WikiMaxIndexLines {
		return fmt.Errorf("wiki index.md exceeds %d line cap; prune or merge old entries first", WikiMaxIndexLines)
	}
	return os.WriteFile(indexPath, []byte(next), state.FilePerm)
}

// LintWiki reports oversized index files and stale file citations pointing at deleted repo files.
func LintWiki(ctx context.Context, repoRoot string) []string {
	_, dir, err := WikiDir(ctx, repoRoot)
	if err != nil {
		return nil
	}
	if !isDir(dir) {
		return nil
	}
	var issues []string
	if raw, rerr := os.ReadFile(filepath.Join(dir, "index.md")); rerr == nil {
		if len(raw) > WikiMaxIndexBytes {
			issues = append(issues, fmt.Sprintf("index.md size %dB exceeds %dB cap", len(raw), WikiMaxIndexBytes))
		}
		if lines := len(strings.Split(strings.TrimRight(string(raw), "\n"), "\n")); lines > WikiMaxIndexLines {
			issues = append(issues, fmt.Sprintf("index.md has %d lines (cap %d)", lines, WikiMaxIndexLines))
		}
	}
	issues = append(issues, lintWikiNoteCitations(filepath.Join(dir, "notes"), repoRoot)...)
	issues = append(issues, lintWikiDuplicateHeadings(filepath.Join(dir, "notes"))...)
	return issues
}

func lintWikiDuplicateHeadings(notesDir string) []string {
	entries, err := os.ReadDir(notesDir)
	if err != nil {
		return nil
	}
	seen := map[string]string{}
	var issues []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") {
			continue
		}
		raw, rerr := os.ReadFile(filepath.Join(notesDir, e.Name()))
		if rerr != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			trim := strings.TrimSpace(line)
			if !strings.HasPrefix(trim, "## ") {
				continue
			}
			key := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(trim, "## ")))
			if key == "" {
				continue
			}
			if prev, exists := seen[key]; exists {
				issues = append(issues, fmt.Sprintf("duplicate/conflicting heading %q in notes/%s and notes/%s", key, prev, e.Name()))
			} else {
				seen[key] = e.Name()
			}
		}
	}
	return issues
}

func lintWikiNoteCitations(notesDir, repoRoot string) []string {
	entries, err := os.ReadDir(notesDir)
	if err != nil {
		return nil
	}
	var issues []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") {
			continue
		}
		raw, rerr := os.ReadFile(filepath.Join(notesDir, e.Name()))
		if rerr != nil {
			continue
		}
		for _, m := range wikiCitationRe.FindAllStringSubmatch(string(raw), -1) {
			rel := filepath.Clean(m[1])
			if strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "..") {
				continue
			}
			if _, serr := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(rel))); os.IsNotExist(serr) {
				issues = append(issues, fmt.Sprintf("notes/%s cites missing file %s", e.Name(), rel))
			}
		}
	}
	return issues
}

func appendWikiFile(path, content string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, state.FilePerm)
	if err != nil {
		return err
	}
	_, werr := f.WriteString(content)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

func wikiSlug(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}
