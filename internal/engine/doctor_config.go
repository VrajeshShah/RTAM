package engine

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/rtam-dev/rtam/internal/config"
	"gopkg.in/yaml.v3"
)

type doctorConfigSummary struct {
	Stack   string `yaml:"stack"`
	Service struct {
		Type string `yaml:"type"`
	} `yaml:"service"`
}

func readConfigSummary(path string) (doctorConfigSummary, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return doctorConfigSummary{}, false
	}
	var sum doctorConfigSummary
	if yaml.Unmarshal(raw, &sum) != nil {
		return doctorConfigSummary{}, true
	}
	return sum, true
}

func checkConfigResolution(repoRoot string) []DoctorCheck {
	teamPath := filepath.Join(repoRoot, "rtam.yaml")
	teamSum, hasTeam := readConfigSummary(teamPath)
	personalPath, perr := config.PersonalConfigPath(repoRoot)
	var persSum doctorConfigSummary
	hasPersonal := false
	if perr == nil && personalPath != "" {
		persSum, hasPersonal = readConfigSummary(personalPath)
	}
	if !hasTeam && !hasPersonal {
		return []DoctorCheck{{
			Name: "config_resolution", Status: "WARN", TrustBoundary: "HOST",
			Detail: "no rtam.yaml or personal ~/.rtam/projects/<project_id>/config/rtam.yaml found (run `rtam init`)",
		}}
	}
	if hasTeam && !hasPersonal {
		return []DoctorCheck{{
			Name: "config_resolution", Status: "OK", TrustBoundary: "HOST",
			Detail: fmt.Sprintf("active=team (%s)", teamPath),
		}}
	}
	if !hasTeam && hasPersonal {
		return []DoctorCheck{{
			Name: "config_resolution", Status: "OK", TrustBoundary: "HOST",
			Detail: fmt.Sprintf("active=personal (%s)", personalPath),
		}}
	}
	checks := []DoctorCheck{{
		Name: "config_resolution", Status: "OK", TrustBoundary: "HOST",
		Detail: fmt.Sprintf("active=team (%s); team config takes precedence over personal", teamPath),
	}}
	detail := fmt.Sprintf("stale personal config also exists at %s (shadowed by %s)", personalPath, teamPath)
	if teamSum.Stack != persSum.Stack || teamSum.Service.Type != persSum.Service.Type {
		detail = fmt.Sprintf("conflicting shadowed personal config at %s (stack=%q type=%q vs team stack=%q type=%q)",
			personalPath, persSum.Stack, persSum.Service.Type, teamSum.Stack, teamSum.Service.Type)
	}
	checks = append(checks, DoctorCheck{
		Name: "config_shadow", Status: "WARN", TrustBoundary: "HOST", Detail: detail,
	})
	return checks
}

func checkLegacyRTAMLayout() []DoctorCheck {
	home, err := config.RTAMHome()
	if err != nil {
		return nil
	}
	var found []string
	for _, old := range []string{"configs", "runs", "wiki"} {
		if info, serr := os.Stat(filepath.Join(home, old)); serr == nil && info.IsDir() {
			found = append(found, old+"/")
		}
	}
	if len(found) == 0 {
		return nil
	}
	return []DoctorCheck{{
		Name: "legacy_layout", Status: "WARN", TrustBoundary: "HOST",
		Detail: fmt.Sprintf("unused pre-v1.8.0 dirs under %s: %v (v1.8.0 uses projects/<id>/ only; safe to rm -rf)", home, found),
	}}
}
