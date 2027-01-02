package engine

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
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

// WikiEntryRequest carries note content and optional Harness² cue/evidence metadata.
type WikiEntryRequest struct {
	Topic     string
	Title     string
	Body      string
	Citations []string
	Cues      []string
	RunID     string
	Outcome   string
}

// WikiMatch represents a cue-ranked wiki lesson returned to Stage 1/2 context digests.
type WikiMatch struct {
	Slug            string   `json:"slug"`
	Title           string   `json:"title"`
	Snippet         string   `json:"snippet"`
	Score           int      `json:"score"`
	Cues            []string `json:"cues,omitempty"`
	RunID           string   `json:"run_id,omitempty"`
	Outcome         string   `json:"outcome,omitempty"`
	HighConvergence bool     `json:"high_convergence,omitempty"`
}

// AddWikiEntry appends a concise, cited note to ~/.rtam/projects/<project_id>/wiki/ while enforcing
// strict index byte/line caps and entry word caps so wiki context never bloats future runs.
func AddWikiEntry(ctx context.Context, repoRoot, topic, title, body string, citations []string) (string, error) {
	return AddWikiEntryWithMeta(ctx, repoRoot, WikiEntryRequest{
		Topic: topic, Title: title, Body: body, Citations: citations,
	})
}

// AddWikiEntryWithMeta appends a wiki note using per-section inline rtam-meta comments.
func AddWikiEntryWithMeta(ctx context.Context, repoRoot string, req WikiEntryRequest) (string, error) {
	title := strings.TrimSpace(req.Title)
	body := strings.TrimSpace(req.Body)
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
	slug := wikiSlug(req.Topic)
	if slug == "" {
		slug = wikiSlug(title)
	}
	if slug == "" {
		slug = "note"
	}
	notePath := filepath.Join(notesDir, slug+".md")
	entry := formatWikiNoteWithMeta(req)
	if err := appendWikiFile(notePath, entry); err != nil {
		return "", err
	}
	if err := updateWikiIndex(filepath.Join(dir, "index.md"), slug, sanitizeWikiMetaValue(title)); err != nil {
		return "", err
	}
	logLine := fmt.Sprintf("%s | %s | %s\n", time.Now().UTC().Format(time.RFC3339), slug, sanitizeWikiMetaValue(title))
	if err := appendWikiFile(filepath.Join(dir, "log.md"), logLine); err != nil {
		return "", err
	}
	return notePath, nil
}

func sanitizeWikiMetaValue(s string) string {
	r := strings.NewReplacer("\r", " ", "\n", " ", "-->", " ", "---", " ", "|", " ", ",", ";", "]", " ", "<", " ", ">", " ")
	return strings.TrimSpace(r.Replace(s))
}

func formatWikiInlineMeta(cues []string, runID, outcome string) string {
	var parts []string
	if safeCues := normalizeCues(cues); len(safeCues) > 0 {
		parts = append(parts, "cues="+strings.Join(safeCues, ","))
	}
	if runID != "" {
		parts = append(parts, "run_id="+sanitizeWikiMetaValue(runID))
	}
	if outcome != "" {
		parts = append(parts, "outcome="+sanitizeWikiMetaValue(outcome))
	}
	return fmt.Sprintf("<!-- rtam-meta: %s -->\n\n", strings.Join(parts, " | "))
}

func sanitizeWikiCitation(s string) string {
	r := strings.NewReplacer("\r", "", "\n", "", "`", "")
	return strings.TrimSpace(r.Replace(s))
}

// formatWikiNoteWithMeta stores metadata per section via inline comments so later notes
// appended to the same topic file never inherit cues, run_id, or outcome from earlier entries.
func formatWikiNoteWithMeta(req WikiEntryRequest) string {
	normCues := normalizeCues(req.Cues)
	runID := strings.TrimSpace(req.RunID)
	outcome := strings.TrimSpace(req.Outcome)
	hasMeta := len(normCues) > 0 || runID != "" || outcome != ""
	var b strings.Builder
	fmt.Fprintf(&b, "## %s\n\n", sanitizeWikiMetaValue(req.Title))
	if hasMeta {
		b.WriteString(formatWikiInlineMeta(normCues, runID, outcome))
	}
	fmt.Fprintf(&b, "%s\n", strings.TrimSpace(req.Body))
	if len(req.Citations) > 0 {
		b.WriteString("\nCitations: ")
		for i, c := range req.Citations {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "`%s`", sanitizeWikiCitation(c))
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")
	return b.String()
}

func sanitizeCueToken(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
			if b.Len() >= 64 {
				break
			}
		}
	}
	return b.String()
}

func normalizeCues(cues []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range cues {
		tok := sanitizeCueToken(c)
		if tok != "" && !seen[tok] {
			seen[tok] = true
			out = append(out, tok)
		}
	}
	sort.Strings(out)
	return out
}

// MatchWikiEntries deterministically ranks wiki lessons by cue and keyword overlap (top limit).
func MatchWikiEntries(ctx context.Context, repoRoot string, keywords []string, stack string, limit int) []WikiMatch {
	if limit <= 0 {
		limit = 3
	}
	_, dir, err := WikiDir(ctx, repoRoot)
	if err != nil {
		return nil
	}
	notesDir := filepath.Join(dir, "notes")
	entries, err := os.ReadDir(notesDir)
	if err != nil {
		return nil
	}
	terms := buildMatchTerms(keywords, stack)
	if len(terms) == 0 {
		return nil
	}
	var matches []WikiMatch
	for _, e := range entries {
		if e.IsDir() || e.Type()&os.ModeSymlink != 0 || !strings.HasSuffix(e.Name(), ".md") {
			continue
		}
		raw, rerr := readWikiFileBounded(filepath.Join(notesDir, e.Name()))
		if rerr != nil {
			continue
		}
		slug := strings.TrimSuffix(e.Name(), ".md")
		for _, m := range parseWikiSections(slug, string(raw)) {
			if score := scoreWikiMatch(m, terms); score > 0 {
				m.Score = score
				m.Snippet = trimWords(m.Snippet, 150)
				matches = append(matches, m)
			}
		}
	}
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].Score != matches[j].Score {
			return matches[i].Score > matches[j].Score
		}
		if matches[i].HighConvergence != matches[j].HighConvergence {
			return matches[i].HighConvergence
		}
		if matches[i].Slug != matches[j].Slug {
			return matches[i].Slug < matches[j].Slug
		}
		return matches[i].Title < matches[j].Title
	})
	if len(matches) > limit {
		return matches[:limit]
	}
	return matches
}

// HasHighConvergenceCue reports whether any matched lesson carries the high_convergence cue.
func HasHighConvergenceCue(matches []WikiMatch) bool {
	for _, m := range matches {
		if m.HighConvergence {
			return true
		}
		for _, c := range m.Cues {
			if c == "high_convergence" {
				return true
			}
		}
	}
	return false
}

func buildMatchTerms(keywords []string, stack string) map[string]bool {
	terms := map[string]bool{}
	if s := strings.ToLower(strings.TrimSpace(stack)); s != "" {
		terms[s] = true
	}
	for _, kw := range keywords {
		for _, tok := range strings.FieldsFunc(strings.ToLower(kw), func(r rune) bool {
			return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' && r != '-'
		}) {
			if len(tok) >= 2 {
				terms[tok] = true
			}
		}
	}
	return terms
}

func parseWikiSections(slug, raw string) []WikiMatch {
	normRaw := strings.ReplaceAll(raw, "\r\n", "\n")
	fmCues, fmRunID, fmOutcome, rest := parseWikiFrontmatter(normRaw)
	chunks := strings.Split(rest, "\n## ")
	var out []WikiMatch
	firstSection := true
	for i, ch := range chunks {
		ch = strings.TrimSpace(ch)
		if ch == "" {
			continue
		}
		title, body := splitWikiSectionHeading(slug, ch, i > 0 || strings.HasPrefix(ch, "## "))
		cues, runID, outcome, cleanBody := parseInlineMeta(body)
		// Legacy YAML frontmatter applies strictly to the first non-empty section so later entries never inherit metadata.
		if firstSection {
			firstSection = false
			cues = normalizeCues(append(append([]string(nil), fmCues...), cues...))
			if runID == "" {
				runID = fmRunID
			}
			if outcome == "" {
				outcome = fmOutcome
			}
		}
		out = append(out, WikiMatch{
			Slug: slug, Title: title, Snippet: strings.TrimSpace(cleanBody),
			Cues: cues, RunID: runID, Outcome: outcome, HighConvergence: hasCueToken(cues, "high_convergence"),
		})
	}
	return out
}

func splitWikiSectionHeading(slug, ch string, hasHeading bool) (string, string) {
	if !hasHeading {
		return slug, ch
	}
	ch = strings.TrimPrefix(ch, "## ")
	if nl := strings.IndexByte(ch, '\n'); nl >= 0 {
		return strings.TrimSpace(ch[:nl]), strings.TrimSpace(ch[nl+1:])
	}
	return strings.TrimSpace(ch), ""
}

func hasCueToken(cues []string, want string) bool {
	for _, c := range cues {
		if c == want {
			return true
		}
	}
	return false
}

func parseWikiFrontmatter(raw string) (cues []string, runID, outcome, rest string) {
	if !strings.HasPrefix(raw, "---\n") {
		return nil, "", "", raw
	}
	end := strings.Index(raw[4:], "\n---")
	if end < 0 {
		return nil, "", "", raw
	}
	fm := raw[4 : 4+end]
	rest = strings.TrimLeft(raw[4+end+4:], "\r\n")
	for _, line := range strings.Split(fm, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "cues":
			v = strings.Trim(v, "[]")
			cues = normalizeCues(strings.Split(v, ","))
		case "run_id":
			runID = v
		case "outcome":
			outcome = v
		}
	}
	return cues, runID, outcome, rest
}

func parseInlineMeta(body string) (cues []string, runID, outcome, clean string) {
	if !strings.HasPrefix(body, "<!-- rtam-meta:") {
		return nil, "", "", body
	}
	end := strings.Index(body, "-->")
	if end < 0 {
		return nil, "", "", body
	}
	payload := strings.TrimSpace(strings.TrimPrefix(body[:end], "<!-- rtam-meta:"))
	for _, part := range strings.Split(payload, "|") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "cues":
			cues = normalizeCues(strings.Split(v, ","))
		case "run_id":
			runID = strings.TrimSpace(v)
		case "outcome":
			outcome = strings.TrimSpace(v)
		}
	}
	return cues, runID, outcome, strings.TrimSpace(body[end+3:])
}

func scoreWikiMatch(m WikiMatch, terms map[string]bool) int {
	score := 0
	for _, c := range m.Cues {
		if terms[strings.ToLower(c)] {
			score += 2
		}
	}
	hay := strings.ToLower(m.Slug + " " + m.Title + " " + m.Snippet)
	for t := range terms {
		if strings.Contains(hay, t) {
			score++
		}
	}
	return score
}

func readWikiFileBounded(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, 64*1024))
}

func trimWords(s string, maxWords int) string {
	fields := strings.Fields(s)
	if len(fields) <= maxWords || maxWords <= 0 {
		return strings.TrimSpace(s)
	}
	return strings.Join(fields[:maxWords], " ") + "..."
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
