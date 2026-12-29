package engine

import (
	"regexp"
	"strings"
)

var (
	ansiPattern   = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)
	bearerPattern = regexp.MustCompile(`(?i)(authorization:\s*(?:bearer|basic)\s+|bearer\s+|x-api-key:\s*)[A-Za-z0-9\-._~+/]+=*`)
	cookiePattern = regexp.MustCompile(`(?i)(cookie:\s*[^\r\n;]+|set-cookie:\s*[^\r\n;]+)`)
	urlCredPat    = regexp.MustCompile(`(?i)(://[^:/\s@]+:)[^@/\s]+@`)
	pwParamPat    = regexp.MustCompile(`(?i)\b(password|passwd|pwd|api_key|secret)\s*=\s*["']?[^\s&"';]+`)
	pemPattern    = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	secretPattern = regexp.MustCompile(`(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9\-_]{20,}|xox[baprs]-[A-Za-z0-9\-]{10,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})`)
)

// RedactSecrets scrubs tokens, cookies, URL credentials, PEM keys, and known secret prefixes from logs and evidence.
func RedactSecrets(text string, extraSecrets []string) string {
	out := ansiPattern.ReplaceAllString(text, "")
	out = pemPattern.ReplaceAllString(out, "[REDACTED_PRIVATE_KEY]")
	out = bearerPattern.ReplaceAllString(out, "${1}[REDACTED]")
	out = cookiePattern.ReplaceAllString(out, "[REDACTED_COOKIE]")
	out = urlCredPat.ReplaceAllString(out, "${1}[REDACTED]@")
	out = pwParamPat.ReplaceAllString(out, "${1}=[REDACTED]")
	out = secretPattern.ReplaceAllString(out, "[REDACTED_SECRET]")
	for _, sec := range extraSecrets {
		if len(sec) >= 6 {
			out = strings.ReplaceAll(out, sec, "[REDACTED]")
		}
	}
	return out
}

// DistillLogs trims ANSI noise and passing lines when logs exceed 150 lines.
func DistillLogs(raw string, extraSecrets []string) []string {
	clean := RedactSecrets(raw, extraSecrets)
	lines := strings.Split(strings.ReplaceAll(clean, "\r\n", "\n"), "\n")
	if len(lines) <= 150 {
		var out []string
		for _, l := range lines {
			if strings.TrimSpace(l) != "" {
				out = append(out, l)
			}
		}
		return out
	}

	var kept []string
	for _, l := range lines {
		trim := strings.TrimSpace(l)
		if trim == "" {
			continue
		}
		low := strings.ToLower(trim)
		if strings.HasPrefix(trim, "=== RUN") ||
			strings.HasPrefix(trim, "--- PASS:") ||
			strings.HasPrefix(trim, "ok ") ||
			strings.Contains(low, "passed in ") ||
			strings.HasPrefix(trim, "downloading ") {
			continue
		}
		kept = append(kept, l)
	}
	if len(kept) > 150 {
		kept = kept[len(kept)-150:]
	}
	return kept
}
