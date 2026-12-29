package runtime

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/rtam-dev/rtam/internal/state"
	"gopkg.in/yaml.v3"
)

var dangerousCapabilities = map[string]bool{
	"ALL":             true,
	"SYS_ADMIN":       true,
	"NET_ADMIN":       true,
	"SYS_PTRACE":      true,
	"SYS_MODULE":      true,
	"DAC_OVERRIDE":    true,
	"DAC_READ_SEARCH": true,
	"SYS_RAWIO":       true,
	"MKNOD":           true,
	"BPF":             true,
	"MAC_ADMIN":       true,
	"MAC_OVERRIDE":    true,
	"SYS_CHROOT":      true,
	"SYS_BOOT":        true,
	"PERFMON":         true,
	"NET_RAW":         true,
}

var forbiddenMountPrefixes = []string{
	"/var/run/docker.sock",
	"/run/podman",
	"/etc",
	"/proc",
	"/sys",
	"/dev",
	"/var/run",
}

// SanitizeComposeConfig validates a Compose manifest (parsed JSON from `<runtime> compose config --format json`)
// against all host-escape & network-escape vectors and returns a sanitized `dast-resolved.yaml`.
func SanitizeComposeConfig(composeJSON []byte, repoRoot, runID string) ([]byte, error) {
	var doc map[string]any
	if err := yaml.Unmarshal(composeJSON, &doc); err != nil {
		return nil, fmt.Errorf("COMPOSESANITIZE_ERROR: parse compose config: %w", err)
	}
	if doc == nil {
		return nil, fmt.Errorf("COMPOSESANITIZE_ERROR: empty compose document")
	}
	if err := rejectExternalComposeResources(doc); err != nil {
		return nil, err
	}
	services, ok := doc["services"].(map[string]any)
	if !ok || len(services) == 0 {
		return nil, fmt.Errorf("COMPOSE_REJECTED: compose file defines no services")
	}
	sanitizedServices := map[string]any{}
	for svcName, rawSvc := range services {
		svc, ok := rawSvc.(map[string]any)
		if !ok {
			continue
		}
		sCopy, err := sanitizeComposeService(svcName, svc, repoRoot, runID)
		if err != nil {
			return nil, err
		}
		sanitizedServices[svcName] = sCopy
	}
	resolved := map[string]any{
		"services": sanitizedServices,
		"networks": map[string]any{
			"rtam_net": map[string]any{
				"external": true,
				"name":     "rtam-net-" + runID,
			},
		},
	}
	if vols, ok := doc["volumes"].(map[string]any); ok {
		resolved["volumes"] = labelComposeVolumes(vols, runID)
	}
	return yaml.Marshal(resolved)
}

func rejectExternalComposeResources(doc map[string]any) error {
	for _, pair := range []struct {
		key, kind string
	}{{"networks", "network"}, {"volumes", "volume"}} {
		items, ok := doc[pair.key].(map[string]any)
		if !ok {
			continue
		}
		for name, raw := range items {
			m, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if ext, _ := m["external"].(bool); ext {
				return fmt.Errorf("COMPOSE_REJECTED: external %s %q is disallowed", pair.kind, name)
			}
			if pair.key == "volumes" {
				if err := validateComposeVolumeDef(name, m); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func validateComposeVolumeDef(name string, m map[string]any) error {
	if drv, _ := m["driver"].(string); drv != "" && drv != "local" {
		return fmt.Errorf("COMPOSE_REJECTED: volume %q uses disallowed driver %q", name, drv)
	}
	if opts, ok := m["driver_opts"]; ok && opts != nil {
		return fmt.Errorf("COMPOSE_REJECTED: volume %q driver_opts bind/custom mounts are disallowed", name)
	}
	return nil
}

func sanitizeComposeService(svcName string, svc map[string]any, repoRoot, runID string) (map[string]any, error) {
	if err := checkComposeServiceHostSafety(svcName, svc); err != nil {
		return nil, err
	}
	if err := checkComposeExtraHosts(svcName, svc["extra_hosts"]); err != nil {
		return nil, err
	}
	if err := validateComposeVolumes(svcName, svc["volumes"], repoRoot); err != nil {
		return nil, err
	}
	svcCopy := map[string]any{}
	for k, v := range svc {
		if k == "networks" || k == "ports" {
			continue
		}
		svcCopy[k] = v
	}
	svcCopy["networks"] = []string{"rtam_net"}
	labels := map[string]any{}
	if existing, ok := svc["labels"].(map[string]any); ok {
		for lk, lv := range existing {
			labels[lk] = lv
		}
	}
	labels["rtam-run-id"] = runID
	svcCopy["labels"] = labels
	return svcCopy, nil
}

func checkComposeServiceHostSafety(svcName string, svc map[string]any) error {
	if err := checkComposeNamespacesAndPrivileges(svcName, svc); err != nil {
		return err
	}
	if err := checkComposeCapsAndSecOpts(svcName, svc); err != nil {
		return err
	}
	return checkComposeBuildSafety(svcName, svc["build"])
}

func checkComposeNamespacesAndPrivileges(svcName string, svc map[string]any) error {
	for _, key := range []string{"network_mode", "pid", "ipc", "userns_mode", "uts", "cgroup", "cgroup_parent"} {
		if val, _ := svc[key].(string); strings.TrimSpace(val) != "" {
			return fmt.Errorf("COMPOSE_REJECTED (%s): %s %q is disallowed", svcName, key, val)
		}
	}
	if priv, _ := svc["privileged"].(bool); priv {
		return fmt.Errorf("COMPOSE_REJECTED (%s): privileged: true is disallowed", svcName)
	}
	for _, key := range []string{"devices", "device_cgroup_rules", "volumes_from", "ports"} {
		if items, ok := svc[key].([]any); ok && len(items) > 0 {
			return fmt.Errorf("COMPOSE_REJECTED (%s): %s is disallowed", svcName, key)
		}
	}
	return nil
}

func checkComposeCapsAndSecOpts(svcName string, svc map[string]any) error {
	if caps, ok := svc["cap_add"].([]any); ok {
		for _, c := range caps {
			cs := strings.ToUpper(strings.TrimPrefix(fmt.Sprint(c), "CAP_"))
			if dangerousCapabilities[cs] {
				return fmt.Errorf("COMPOSE_REJECTED (%s): dangerous cap_add %q is disallowed", svcName, cs)
			}
		}
	}
	if secOpts, ok := svc["security_opt"].([]any); ok {
		for _, opt := range secOpts {
			norm := strings.ToLower(strings.TrimSpace(fmt.Sprint(opt)))
			if isUnsafeSecurityOpt(norm) {
				return fmt.Errorf("COMPOSE_REJECTED (%s): unsafe security_opt %q is disallowed", svcName, opt)
			}
		}
	}
	return nil
}

func checkComposeBuildSafety(svcName string, rawBuild any) error {
	b, ok := rawBuild.(map[string]any)
	if !ok {
		return nil
	}
	if priv, _ := b["privileged"].(bool); priv {
		return fmt.Errorf("COMPOSE_REJECTED (%s): build.privileged is disallowed", svcName)
	}
	if net, _ := b["network"].(string); strings.TrimSpace(net) != "" && strings.TrimSpace(net) != "default" {
		return fmt.Errorf("COMPOSE_REJECTED (%s): build.network %q is disallowed", svcName, net)
	}
	for _, key := range []string{"additional_contexts", "secrets", "ssh"} {
		if v, exists := b[key]; exists && v != nil {
			return fmt.Errorf("COMPOSE_REJECTED (%s): build.%s is disallowed", svcName, key)
		}
	}
	return nil
}

func isUnsafeSecurityOpt(norm string) bool {
	compact := strings.ReplaceAll(strings.ReplaceAll(norm, " ", ""), ":", "=")
	if compact == "apparmor=unconfined" || compact == "seccomp=unconfined" ||
		compact == "systempaths=unconfined" || compact == "label=disable" ||
		strings.Contains(compact, "label=type=spc_t") {
		return true
	}
	return strings.HasPrefix(compact, "seccomp=") && compact != "seccomp=default"
}

func checkComposeExtraHosts(svcName string, raw any) error {
	switch h := raw.(type) {
	case []any:
		for _, item := range h {
			if strings.Contains(fmt.Sprint(item), "host-gateway") {
				return fmt.Errorf("COMPOSE_REJECTED (%s): host-gateway in extra_hosts is disallowed", svcName)
			}
		}
	case map[string]any:
		for _, v := range h {
			if strings.Contains(fmt.Sprint(v), "host-gateway") {
				return fmt.Errorf("COMPOSE_REJECTED (%s): host-gateway in extra_hosts is disallowed", svcName)
			}
		}
	}
	return nil
}

func labelComposeVolumes(vols map[string]any, runID string) map[string]any {
	labeled := map[string]any{}
	for vn, vraw := range vols {
		vm := map[string]any{}
		if m, ok := vraw.(map[string]any); ok {
			for k, v := range m {
				vm[k] = v
			}
		}
		vm["labels"] = map[string]any{"rtam-run-id": runID}
		labeled[vn] = vm
	}
	return labeled
}

func validateComposeVolumes(svcName string, rawVols any, repoRoot string) error {
	vols, ok := rawVols.([]any)
	if !ok {
		return nil
	}
	cleanRoot := filepath.Clean(repoRoot)
	for _, v := range vols {
		src, vtype := extractVolumeSource(v)
		if vtype == "bind" || strings.HasPrefix(src, "/") {
			if err := validateBindMountSource(svcName, src, cleanRoot); err != nil {
				return err
			}
		}
	}
	return nil
}

func extractVolumeSource(v any) (string, string) {
	switch item := v.(type) {
	case string:
		parts := strings.Split(item, ":")
		if len(parts) >= 2 && (strings.HasPrefix(parts[0], "/") || strings.HasPrefix(parts[0], ".") || strings.Contains(parts[0], "/")) {
			return parts[0], "bind"
		}
	case map[string]any:
		vt, _ := item["type"].(string)
		src, _ := item["source"].(string)
		return src, vt
	}
	return "", ""
}

func validateBindMountSource(svcName, src, cleanRoot string) error {
	norm := filepath.ToSlash(filepath.Clean(src))
	if isForbiddenBindPath(norm, src) {
		return fmt.Errorf("COMPOSE_REJECTED (%s): forbidden host mount %q", svcName, src)
	}
	resolvedRoot := cleanRoot
	if cleanRoot != "" {
		if r, err := filepath.EvalSymlinks(cleanRoot); err == nil {
			resolvedRoot = filepath.Clean(r)
		}
	}
	if !filepath.IsAbs(src) {
		if norm == ".." || strings.HasPrefix(norm, "../") {
			return fmt.Errorf("COMPOSE_REJECTED (%s): relative bind mount %q escapes repository root", svcName, src)
		}
		if cleanRoot == "" {
			return fmt.Errorf("COMPOSE_REJECTED (%s): relative bind mount %q cannot be verified without repository root", svcName, src)
		}
		src = filepath.Join(resolvedRoot, filepath.FromSlash(norm))
	}
	resolvedSrc := resolvePathSymlinks(src)
	resolvedNorm := filepath.ToSlash(filepath.Clean(resolvedSrc))
	if isForbiddenBindPath(resolvedNorm, resolvedSrc) {
		return fmt.Errorf("COMPOSE_REJECTED (%s): forbidden host mount %q (resolves to %q)", svcName, src, resolvedSrc)
	}
	if resolvedRoot != "" {
		rel, err := filepath.Rel(resolvedRoot, resolvedSrc)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("COMPOSE_REJECTED (%s): host bind mount %q escapes repository root", svcName, src)
		}
	}
	return nil
}

func isForbiddenBindPath(norm, raw string) bool {
	if strings.Contains(norm, "podman.sock") || strings.Contains(norm, "docker.sock") {
		return true
	}
	for _, bad := range forbiddenMountPrefixes {
		prefix := strings.TrimSuffix(bad, "/")
		if norm == prefix || strings.HasPrefix(norm, prefix+"/") || raw == prefix || strings.HasPrefix(raw, prefix+"/") {
			return true
		}
	}
	return false
}

func resolvePathSymlinks(p string) string {
	clean := filepath.Clean(p)
	var tail []string
	cur := clean
	for {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			resolved := filepath.Clean(r)
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return resolved
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return clean
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

// NewAttemptID returns a collision-free per-attempt resource identifier derived from runID.
func NewAttemptID(runID string) string {
	var b [3]byte
	_, _ = rand.Read(b[:])
	return runID + "-" + hex.EncodeToString(b[:])
}

// CreateIsolatedNetwork creates an internal-only container network labeled with rtam-run-id=<runID>.
// If an exact-named stale network already exists, it fails clearly with DAST_INFRA_ERROR so retries never burn code attempts.
func CreateIsolatedNetwork(ctx context.Context, env *ContainerEnv, runID string) (string, error) {
	netName := "rtam-net-" + runID
	cmd := exec.CommandContext(ctx, env.Binary, "network", "create", "--internal", "--label", "rtam-run-id="+runID, netName)
	cmd.Env = env.SubprocessEnv()
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(out.String())
		return "", fmt.Errorf("DAST_INFRA_ERROR: create internal network %s: %w\n%s", netName, err, msg)
	}
	return netName, nil
}

// EnsureIsolatedNetwork checks whether netName currently exists in the container runtime and
// recreates it with label rtam-run-id=<runID> if it disappeared (e.g. Colima/Docker idle network loss).
func EnsureIsolatedNetwork(ctx context.Context, env *ContainerEnv, runID, netName string) (string, error) {
	if strings.TrimSpace(netName) == "" {
		netName = "rtam-net-" + runID
	}
	if networkExists(ctx, env, netName) {
		return netName, nil
	}
	created, err := CreateIsolatedNetwork(ctx, env, runID)
	if err != nil && networkExists(ctx, env, netName) {
		return netName, nil
	}
	return created, err
}

func networkExists(ctx context.Context, env *ContainerEnv, netName string) bool {
	cmd := exec.CommandContext(ctx, env.Binary, "network", "inspect", netName)
	cmd.Env = env.SubprocessEnv()
	return cmd.Run() == nil
}

func isNetworkNotFoundOutput(out string) bool {
	low := strings.ToLower(out)
	return strings.Contains(low, "network ") && strings.Contains(low, " not found")
}

// CleanupRunResources removes only containers, networks, and RTAM-labeled volumes matching rtam-run-id=<runID>.
func CleanupRunResources(ctx context.Context, env *ContainerEnv, runID, resolvedComposePath string) {
	if env == nil {
		return
	}
	if resolvedComposePath != "" {
		// Never pass `-v` by default; label pruning removes only RTAM-created volumes.
		down := exec.CommandContext(ctx, env.Binary, "compose", "-f", resolvedComposePath, "-p", "rtam-"+runID, "down", "--remove-orphans")
		down.Env = env.SubprocessEnv()
		_ = down.Run()
		_ = os.Remove(resolvedComposePath)
	}

	labelFilter := "label=rtam-run-id=" + runID
	for _, spec := range []struct {
		listArgs []string
		rmCmd    []string
	}{
		{[]string{"ps", "-aq", "--filter", labelFilter}, []string{"rm", "-f"}},
		{[]string{"network", "ls", "-q", "--filter", labelFilter}, []string{"network", "rm"}},
		{[]string{"volume", "ls", "-q", "--filter", labelFilter}, []string{"volume", "rm", "-f"}},
	} {
		listCmd := exec.CommandContext(ctx, env.Binary, spec.listArgs...)
		listCmd.Env = env.SubprocessEnv()
		out, err := listCmd.Output()
		if err != nil {
			continue
		}
		for _, id := range strings.Fields(string(out)) {
			rmArgs := append(append([]string(nil), spec.rmCmd...), id)
			rm := exec.CommandContext(ctx, env.Binary, rmArgs...)
			rm.Env = env.SubprocessEnv()
			_ = rm.Run()
		}
	}

	rmi := exec.CommandContext(ctx, env.Binary, "rmi", "-f", "rtam-dast-"+runID)
	rmi.Env = env.SubprocessEnv()
	_ = rmi.Run()
}

// RegisterSignalCleanup installs SIGINT/SIGTERM traps to forcibly prune labeled resources on abort.
func RegisterSignalCleanup(env *ContainerEnv, runID string, resolvedComposePath *atomic.Pointer[string]) func() {
	sigCh := make(chan os.Signal, 2)
	done := make(chan struct{})
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		select {
		case sig := <-sigCh:
			resolved := ""
			if resolvedComposePath != nil {
				if p := resolvedComposePath.Load(); p != nil {
					resolved = *p
				}
			}
			cleanCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			CleanupRunResources(cleanCtx, env, runID, resolved)
			cancel()
			if sig == syscall.SIGTERM {
				os.Exit(143)
			}
			os.Exit(130)
		case <-done:
			return
		}
	}()
	return func() {
		signal.Stop(sigCh)
		close(done)
	}
}

// WriteResolvedCompose writes dast-resolved.yaml with 0600 permissions inside the run directory.
func WriteResolvedCompose(runDir string, content []byte) (string, error) {
	p := filepath.Join(runDir, "dast-resolved.yaml")
	if err := os.WriteFile(p, content, state.FilePerm); err != nil {
		return "", err
	}
	return p, nil
}
