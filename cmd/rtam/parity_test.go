package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var reSkillRunCmd = regexp.MustCompile("`rtam run ([a-z][a-z0-9-]*)")

func TestRunUsageAndSkillParity(t *testing.T) {
	mainBytes, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(mainBytes)
	usageIdx := strings.Index(src, "func printRunUsage()")
	if usageIdx < 0 {
		t.Fatal("printRunUsage not found in main.go")
	}
	usageBlock := src[usageIdx:]
	if end := strings.Index(usageBlock, "func printUsage()"); end > 0 {
		usageBlock = usageBlock[:end]
	}

	// Parse canonical step names registered in cmdRun's steps map.
	cmdRunIdx := strings.Index(src, "func cmdRun(")
	stepsBlock := src[cmdRunIdx:usageIdx]
	reKey := regexp.MustCompile(`"([a-z][a-z0-9-]*)":`)
	knownSteps := map[string]bool{}
	for _, m := range reKey.FindAllStringSubmatch(stepsBlock, -1) {
		knownSteps[m[1]] = true
	}

	// Every canonical (non-alias) step must appear in printRunUsage().
	aliasSkip := map[string]bool{
		"check-architect": true, "save-answers": true, "confirm-intent": true,
		"verify-fast": true, "verify-full": true, "check-audit": true, "verify-commit": true,
	}
	for step := range knownSteps {
		if aliasSkip[step] {
			continue
		}
		if !strings.Contains(usageBlock, step) {
			t.Errorf("cmdRun step %q is missing from printRunUsage()", step)
		}
	}

	// Every `rtam run <step>` mentioned in templates/skills/rtam/SKILL.md must be a real cmdRun step.
	skillPath := filepath.Join("..", "..", "templates", "skills", "rtam", "SKILL.md")
	skillBytes, err := os.ReadFile(skillPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range reSkillRunCmd.FindAllStringSubmatch(string(skillBytes), -1) {
		step := m[1]
		if !knownSteps[step] {
			t.Errorf("SKILL.md references unknown `rtam run %s` step", step)
		}
	}
}

func TestNoLegacyPathsOrRemovedFlags(t *testing.T) {
	forbidden := []struct {
		needle string
		reason string
	}{
		{"~/.rtam/configs", "legacy pre-v1.8.0 config path"},
		{"~/.rtam/runs", "legacy pre-v1.8.0 runs path"},
		{"~/.rtam/wiki", "legacy pre-v1.8.0 wiki path"},
		{"approve-breaking", "removed v1.8.0 alias (use `rtam run approve`)"},
		{"--with-skill", "removed flag (skills install at user level only)"},
		{"rtam verify-commit", "removed flat alias (use `rtam run commit`)"},
		{"rtam approve-deps", "removed flat alias (use `rtam run approve`)"},
		{"rtam run eval [--full]", "non-existent eval --full flag"},
		{"rtam run evidence --run-id", "invalid evidence command (use `rtam run evidence export --output`)"},
	}
	roots := []string{
		filepath.Join("..", "..", "templates", "skills"),
		filepath.Join("..", "..", "cmd"),
		filepath.Join("..", "..", "internal"),
	}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(p string, d os.DirEntry, werr error) error {
			if werr != nil || d.IsDir() {
				return werr
			}
			if strings.HasSuffix(p, "_test.go") {
				return nil
			}
			if !strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, ".md") {
				return nil
			}
			raw, rerr := os.ReadFile(p)
			if rerr != nil {
				return rerr
			}
			text := string(raw)
			for _, f := range forbidden {
				if strings.Contains(text, f.needle) {
					t.Errorf("%s contains forbidden %q (%s)", p, f.needle, f.reason)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
