package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/rtam-dev/rtam/internal/state"
	"github.com/rtam-dev/rtam/templates"
)

// InstallState persists user-level RTAM setup choices at ~/.rtam/install.json
// so `rtam upgrade` self-heals skills without requiring `rtam setup` again.
type InstallState struct {
	SchemaVersion int      `json:"schema_version"`
	RTAMVersion   string   `json:"rtam_version"`
	Stacks        []string `json:"stacks,omitempty"`
	ScannerMode   string   `json:"scanner_mode,omitempty"`
	SkillTargets  []string `json:"skill_targets,omitempty"`
	SkillHash     string   `json:"skill_hash,omitempty"`
	ImageRoles    []string `json:"image_roles,omitempty"`
}

var canonicalSkillOrder = []string{"claude", "antigravity", "codex", "copilot"}

// InstallStatePath returns ~/.rtam/install.json.
func InstallStatePath() (string, error) {
	home, err := state.RTAMHome()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "install.json"), nil
}

// LoadInstallState reads ~/.rtam/install.json (returns os.ErrNotExist if absent).
func LoadInstallState() (*InstallState, error) {
	p, err := InstallStatePath()
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var st InstallState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parse install state %s: %w", p, err)
	}
	return &st, nil
}

// SaveInstallState atomically writes ~/.rtam/install.json with 0600 permissions.
func SaveInstallState(st *InstallState) error {
	p, err := InstallStatePath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), state.DirPerm); err != nil {
		return err
	}
	if st.SchemaVersion == 0 {
		st.SchemaVersion = 1
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), state.FilePerm); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// ResolveSkillTargets expands "auto" (existing harness dirs only), ""/"all", or validates a single harness key.
func ResolveSkillTargets(target string) ([]string, error) {
	norm := strings.ToLower(strings.TrimSpace(target))
	if norm == "auto" {
		return DetectExistingUserSkillTargets(), nil
	}
	if norm == "" || norm == "all" {
		return append([]string(nil), canonicalSkillOrder...), nil
	}
	if _, ok := userSkillPaths(norm, ""); !ok {
		return nil, fmt.Errorf("unknown --target %q (want auto|claude|antigravity|copilot|codex|all)", target)
	}
	return []string{norm}, nil
}

func userSkillPaths(target, home string) (string, bool) {
	switch target {
	case "claude":
		return filepath.Join(home, ".claude", "skills", "rtam"), true
	case "antigravity":
		return filepath.Join(home, ".gemini", "config", "skills", "rtam"), true
	case "codex":
		return filepath.Join(home, ".agents", "skills", "rtam"), true
	case "copilot":
		return filepath.Join(home, ".copilot", "skills", "rtam"), true
	default:
		return "", false
	}
}

func userHarnessParentDir(target, home string) string {
	switch target {
	case "claude":
		return filepath.Join(home, ".claude")
	case "antigravity":
		return filepath.Join(home, ".gemini", "config")
	case "codex":
		return filepath.Join(home, ".agents")
	case "copilot":
		return filepath.Join(home, ".copilot")
	default:
		return ""
	}
}

// DetectExistingUserSkillTargets discovers harnesses that either already have skills/rtam
// or have their user-level config directory present on this machine.
func DetectExistingUserSkillTargets() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	var found []string
	for _, t := range canonicalSkillOrder {
		skillDir, ok := userSkillPaths(t, home)
		if !ok {
			continue
		}
		parentDir := userHarnessParentDir(t, home)
		exists := isDir(skillDir) || isDir(parentDir)
		if t == "antigravity" && !exists {
			exists = isDir(filepath.Join(home, ".gemini"))
		}
		if exists {
			found = append(found, t)
		}
	}
	return found
}

// EmbeddedSkillHash computes a deterministic SHA-256 over templates/skills/rtam/.
func EmbeddedSkillHash() (string, error) {
	var rels []string
	err := fs.WalkDir(templates.FS, "skills/rtam", func(p string, d fs.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return werr
		}
		rels = append(rels, strings.TrimPrefix(p, "skills/rtam/"))
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Strings(rels)
	h := sha256.New()
	for _, rel := range rels {
		data, rerr := templates.FS.ReadFile("skills/rtam/" + rel)
		if rerr != nil {
			return "", rerr
		}
		h.Write([]byte(rel + "\x00"))
		h.Write(data)
		h.Write([]byte("\x00"))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// DirSkillHash computes the same SHA-256 format over an installed skill directory.
func DirSkillHash(root string) (string, error) {
	var rels []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return werr
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return rerr
		}
		rels = append(rels, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Strings(rels)
	h := sha256.New()
	for _, rel := range rels {
		data, rerr := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if rerr != nil {
			return "", rerr
		}
		h.Write([]byte(rel + "\x00"))
		h.Write(data)
		h.Write([]byte("\x00"))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
