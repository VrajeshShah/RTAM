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
