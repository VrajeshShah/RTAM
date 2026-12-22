package policies

import (
	"embed"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// FS embeds RTAM-authored default OPA/Conftest Rego policies (MIT License).
//
//go:embed sql_migrations.rego k8s_terraform.rego dockerfile.rego licenses.rego
var FS embed.FS

// MaterializeEffective writes embedded default policies into destDir and overlays any
// non-test .rego files found in <repoRoot>/policies and <repoRoot>/policies/incident-rules.
func MaterializeEffective(destDir, repoRoot string) error {
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return err
	}
	err := fs.WalkDir(FS, ".", func(p string, d fs.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return werr
		}
		data, err := FS.ReadFile(p)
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
	for _, sub := range []string{"policies", filepath.Join("policies", "incident-rules")} {
		srcDir := filepath.Join(repoRoot, sub)
		entries, rerr := os.ReadDir(srcDir)
		if rerr != nil {
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".rego") || strings.HasSuffix(name, "_test.rego") {
				continue
			}
			data, rerr := os.ReadFile(filepath.Join(srcDir, name))
			if rerr != nil {
				return rerr
			}
			dstName := name
			if strings.HasSuffix(sub, "incident-rules") {
				dstName = "incident-" + name
			}
			if werr := os.WriteFile(filepath.Join(destDir, dstName), data, 0o600); werr != nil {
				return werr
			}
		}
	}
	return nil
}
