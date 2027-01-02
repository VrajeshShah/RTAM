package state

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
)

// GitClient executes strictly read-only Git commands allowed by RTAM.
type GitClient struct {
	RepoRoot string
}

// PorcelainEntry represents one record from `git status --porcelain=v1 -z -uall`.
type PorcelainEntry struct {
	XY      string
	Path    string
	OldPath string // Populated for renames/copies ('R' or 'C')
}

// DiffEntry represents one record from `git diff --name-status -z` or `--raw -z`.
type DiffEntry struct {
	Status  string // A, M, D, R, C, T
	Path    string
	OldPath string
	NewMode string
	NewSHA  string
}

// NewGitClient discovers the Git repository root via `git rev-parse --show-toplevel`.
func NewGitClient(ctx context.Context, startDir string) (*GitClient, error) {
	out, err := runGit(ctx, startDir, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, fmt.Errorf("not a git repository: %w", err)
	}
	root := strings.TrimSpace(string(out))
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	return &GitClient{RepoRoot: root}, nil
}

// RevParse resolves a ref (e.g. "HEAD") to its full commit SHA.
func (g *GitClient) RevParse(ctx context.Context, ref string) (string, error) {
	out, err := runGit(ctx, g.RepoRoot, "rev-parse", "--verify", ref)
	if err != nil {
		return "", fmt.Errorf("git rev-parse %s: %w", ref, err)
	}
	return strings.TrimSpace(string(out)), nil
}

// IsAncestor verifies that baseSHA is an ancestor of targetSHA (`git merge-base --is-ancestor`).
func (g *GitClient) IsAncestor(ctx context.Context, baseSHA, targetSHA string) (bool, error) {
	cmd := exec.CommandContext(ctx, "git", "merge-base", "--is-ancestor", baseSHA, targetSHA)
	cmd.Dir = g.RepoRoot
	err := cmd.Run()
	if err == nil {
		return true, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		return false, nil
	}
	return false, fmt.Errorf("git merge-base --is-ancestor: %w", err)
}

// MergeBase resolves the common ancestor SHA of two refs (`git merge-base`).
func (g *GitClient) MergeBase(ctx context.Context, a, b string) (string, error) {
	out, err := runGit(ctx, g.RepoRoot, "merge-base", a, b)
	if err != nil {
		return "", fmt.Errorf("git merge-base %s %s: %w", a, b, err)
	}
	return strings.TrimSpace(string(out)), nil
}

// LogMessages returns raw commit message bodies for a revision range (`git log --format=%B`).
func (g *GitClient) LogMessages(ctx context.Context, revRange string) (string, error) {
	out, err := runGit(ctx, g.RepoRoot, "log", "--format=%B", revRange)
	if err != nil {
		return "", fmt.Errorf("git log %s: %w", revRange, err)
	}
	return string(out), nil
}

// StatusPorcelain lists working tree & staged changes via `git status --porcelain=v1 -z -uall`.
func (g *GitClient) StatusPorcelain(ctx context.Context) ([]PorcelainEntry, error) {
	out, err := runGit(ctx, g.RepoRoot, "status", "--porcelain=v1", "-z", "-uall")
	if err != nil {
		return nil, fmt.Errorf("git status: %w", err)
	}
	return parsePorcelainZ(out), nil
}

// DiffNameStatus returns tracked changes between baseSHA and the working tree (or targetSHA if non-empty).
func (g *GitClient) DiffNameStatus(ctx context.Context, baseSHA, targetSHA string) ([]DiffEntry, error) {
	args := []string{"diff", "--name-status", "-z", baseSHA}
	if targetSHA != "" {
		args = append(args, targetSHA)
	}
	out, err := runGit(ctx, g.RepoRoot, args...)
	if err != nil {
		return nil, fmt.Errorf("git diff --name-status: %w", err)
	}
	return parseDiffNameStatusZ(out), nil
}

// DiffRaw returns raw mode/blob metadata between baseSHA and targetSHA via `git diff --raw -z`.
func (g *GitClient) DiffRaw(ctx context.Context, baseSHA, targetSHA string) ([]DiffEntry, error) {
	args := []string{"diff", "--raw", "-z", baseSHA}
	if targetSHA != "" {
		args = append(args, targetSHA)
	}
	out, err := runGit(ctx, g.RepoRoot, args...)
	if err != nil {
		return nil, fmt.Errorf("git diff --raw: %w", err)
	}
	return parseDiffRawZ(out), nil
}

// DiffNumStat returns added and deleted line counts between baseSHA and targetSHA.
// Binary entries ("-") are ignored.
func (g *GitClient) DiffNumStat(ctx context.Context, baseSHA, targetSHA string) (int, int, error) {
	args := []string{"diff", "--numstat", baseSHA}
	if targetSHA != "" {
		args = append(args, targetSHA)
	}
	out, err := runGit(ctx, g.RepoRoot, args...)
	if err != nil {
		return 0, 0, fmt.Errorf("git diff --numstat: %w", err)
	}
	var added, deleted int
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.SplitN(line, "\t", 3)
		if len(fields) < 2 || fields[0] == "-" || fields[1] == "-" {
			continue
		}
		var a, d int
		_, _ = fmt.Sscanf(fields[0], "%d", &a)
		_, _ = fmt.Sscanf(fields[1], "%d", &d)
		added += a
		deleted += d
	}
	return added, deleted, nil
}

// DiffUnifiedZero returns `git diff -U0` with normalized prefixes, unquoted UTF-8 paths, and no external diff/textconv.
func (g *GitClient) DiffUnifiedZero(ctx context.Context, baseSHA string, paths ...string) (string, error) {
	args := []string{"-c", "core.quotepath=false", "diff", "-U0", "--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/", baseSHA}
	if len(paths) > 0 {
		args = append(args, "--")
		args = append(args, paths...)
	}
	out, err := runGit(ctx, g.RepoRoot, args...)
	if err != nil {
		return "", fmt.Errorf("git diff -U0: %w", err)
	}
	return string(out), nil
}

// ShowFile reads a file's exact bytes at rev via `git show <rev>:<path>`.
func (g *GitClient) ShowFile(ctx context.Context, rev, relPath string) ([]byte, error) {
	spec := fmt.Sprintf("%s:%s", rev, filepath.ToSlash(relPath))
	out, err := runGit(ctx, g.RepoRoot, "show", spec)
	if err != nil {
		return nil, fmt.Errorf("git show %s: %w", spec, err)
	}
	return out, nil
}

// LsFiles runs `git ls-files` with the provided read-only flags.
func (g *GitClient) LsFiles(ctx context.Context, args ...string) ([]string, error) {
	fullArgs := append([]string{"ls-files", "-z"}, args...)
	out, err := runGit(ctx, g.RepoRoot, fullArgs...)
	if err != nil {
		return nil, fmt.Errorf("git ls-files: %w", err)
	}
	var res []string
	for _, part := range bytes.Split(out, []byte{0}) {
		if len(part) > 0 {
			res = append(res, string(part))
		}
	}
	return res, nil
}

func runGit(ctx context.Context, dir string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, errors.New(msg)
	}
	return stdout.Bytes(), nil
}

func parsePorcelainZ(data []byte) []PorcelainEntry {
	tokens := bytes.Split(data, []byte{0})
	var entries []PorcelainEntry
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if len(tok) < 4 {
			continue
		}
		xy := string(tok[:2])
		p := string(tok[3:])
		entry := PorcelainEntry{XY: xy, Path: p}
		if xy[0] == 'R' || xy[0] == 'C' || xy[1] == 'R' || xy[1] == 'C' {
			if i+1 < len(tokens) {
				entry.OldPath = string(tokens[i+1])
				i++
			}
		}
		entries = append(entries, entry)
	}
	return entries
}

func parseDiffNameStatusZ(data []byte) []DiffEntry {
	tokens := bytes.Split(data, []byte{0})
	var entries []DiffEntry
	for i := 0; i < len(tokens); i++ {
		tok := string(tokens[i])
		if tok == "" {
			continue
		}
		status := tok[:1]
		if status == "R" || status == "C" {
			if i+2 >= len(tokens) {
				break
			}
			entries = append(entries, DiffEntry{
				Status:  status,
				OldPath: string(tokens[i+1]),
				Path:    string(tokens[i+2]),
			})
			i += 2
		} else {
			if i+1 >= len(tokens) {
				break
			}
			entries = append(entries, DiffEntry{
				Status: status,
				Path:   string(tokens[i+1]),
			})
			i++
		}
	}
	return entries
}

func parseDiffRawZ(data []byte) []DiffEntry {
	tokens := bytes.Split(data, []byte{0})
	var entries []DiffEntry
	for i := 0; i < len(tokens); i++ {
		meta := string(tokens[i])
		if meta == "" || !strings.HasPrefix(meta, ":") {
			continue
		}
		fields := strings.Fields(meta[1:])
		if len(fields) < 5 {
			continue
		}
		newMode := fields[1]
		newSHA := fields[3]
		status := fields[4][:1]
		if status == "R" || status == "C" {
			if i+2 >= len(tokens) {
				break
			}
			entries = append(entries, DiffEntry{
				Status:  status,
				NewMode: newMode,
				NewSHA:  newSHA,
				OldPath: string(tokens[i+1]),
				Path:    string(tokens[i+2]),
			})
			i += 2
		} else {
			if i+1 >= len(tokens) {
				break
			}
			entries = append(entries, DiffEntry{
				Status:  status,
				NewMode: newMode,
				NewSHA:  newSHA,
				Path:    string(tokens[i+1]),
			})
			i++
		}
	}
	return entries
}
