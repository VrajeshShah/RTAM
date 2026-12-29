package config

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// NormalizeRemoteURL canonicalizes SSH/HTTPS/git remote URLs to lowercase host/path
// so clones, folder moves, worktrees, and symlinked paths share one stable wiki identity.
func NormalizeRemoteURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	for _, prefix := range []string{"https://", "http://", "ssh://", "git://"} {
		if strings.HasPrefix(strings.ToLower(s), prefix) {
			s = s[len(prefix):]
			break
		}
	}
	if at := strings.Index(s, "@"); at >= 0 {
		s = s[at+1:]
	}
	// Convert SCP-style "github.com:org/repo" to "github.com/org/repo".
	if slash := strings.Index(s, "/"); slash > 0 {
		if colon := strings.Index(s[:slash], ":"); colon > 0 {
			s = s[:colon] + "/" + s[colon+1:]
		}
	}
	s = strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(s), "/"), ".git")
	return strings.Trim(s, "/")
}

// ProjectDir returns the single unified per-project directory ~/.rtam/projects/<project_id>
// using stable ComputeWikiID (remote.origin.url -> root commit SHA -> canonical path).
// No legacy ~/.rtam/{configs,runs,wiki} fallback is maintained.
func ProjectDir(ctx context.Context, repoRoot string) (projectID, dir string, err error) {
	home, err := RTAMHome()
	if err != nil {
		return "", "", err
	}
	id := ComputeWikiID(ctx, repoRoot)
	return id, filepath.Join(home, "projects", id), nil
}

// ComputeWikiID returns a stable `<slug>-<8-char-hash>` identifier for a repo's wiki:
//  1. Normalized `remote.origin.url` (survives moves, clones, symlinks, worktrees)
//  2. First root commit SHA (survives local folder moves, renames, worktrees)
//  3. Canonical symlink-resolved directory path (empty repo fallback)
func ComputeWikiID(ctx context.Context, repoRoot string) string {
	if remote := gitSingleLine(ctx, repoRoot, "config", "--get", "remote.origin.url"); remote != "" {
		if norm := NormalizeRemoteURL(remote); norm != "" {
			return formatStableID(filepath.Base(norm), "remote:"+norm)
		}
	}
	if roots := gitRootCommits(ctx, repoRoot); len(roots) > 0 {
		return formatStableID("repo", "root:"+roots[0])
	}
	canon := filepath.Clean(repoRoot)
	if resolved, err := filepath.EvalSymlinks(canon); err == nil {
		canon = resolved
	}
	return ComputeRepoID(canon)
}

func formatStableID(base, seed string) string {
	slug := sanitizeSlug(base)
	sum := sha256.Sum256([]byte(seed))
	return slug + "-" + hex.EncodeToString(sum[:])[:8]
}

func sanitizeSlug(base string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(base) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		return "repo"
	}
	return slug
}

func gitSingleLine(ctx context.Context, dir string, args ...string) string {
	full := append([]string{"-C", dir}, args...)
	out, err := exec.CommandContext(ctx, "git", full...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func gitRootCommits(ctx context.Context, dir string) []string {
	raw := gitSingleLine(ctx, dir, "rev-list", "--max-parents=0", "HEAD")
	if raw == "" {
		return nil
	}
	lines := strings.Fields(raw)
	sort.Strings(lines)
	return lines
}
