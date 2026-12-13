package containers

import (
	"embed"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// OpenGrepRulesFS embeds RTAM-authored default OpenGrep rules (MIT License).
//
//go:embed gate-runner/rules/opengrep/*.yaml
var OpenGrepRulesFS embed.FS

// MaterializeOpenGrepRules writes embedded MIT OpenGrep rules into destDir and overlays any
// custom YAML rules from <repoRoot>/.rtam/rules/opengrep or <repoRoot>/containers/gate-runner/rules/opengrep.
func MaterializeOpenGrepRules(destDir, repoRoot string) error {
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return err
	}
	err := fs.WalkDir(OpenGrepRulesFS, ".", func(p string, d fs.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return werr
		}
		data, err := OpenGrepRulesFS.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(destDir, filepath.Base(p)), data, 0o600)
	})
	if err != nil {
		return err
	}
	if repoRoot == "" {
		return nil
	}
	for _, sub := range []string{
		filepath.Join(".rtam", "rules", "opengrep"),
		filepath.Join("containers", "gate-runner", "rules", "opengrep"),
	} {
		srcDir := filepath.Join(repoRoot, sub)
		entries, rerr := os.ReadDir(srcDir)
		if rerr != nil {
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || (!strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml")) {
				continue
			}
			data, rerr := os.ReadFile(filepath.Join(srcDir, name))
			if rerr != nil {
				return rerr
			}
			if werr := os.WriteFile(filepath.Join(destDir, name), data, 0o600); werr != nil {
				return werr
			}
		}
	}
	return nil
}
