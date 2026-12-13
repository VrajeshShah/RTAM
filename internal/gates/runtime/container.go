package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/rtam-dev/rtam/internal/gates"
)

// ContainerEnv holds resolved container runtime binary and environment settings.
type ContainerEnv struct {
	Binary        string // "podman" or "docker"
	DockerHost    string
	Rootless      bool
	SELinuxSuffix string
}

// DetectContainerEnv resolves podman (preferred) or docker fallback plus socket/SELinux env.
func DetectContainerEnv(ctx context.Context) (*ContainerEnv, error) {
	bin, err := gates.DetectContainerRuntime()
	if err != nil {
		return nil, err
	}
	env := &ContainerEnv{
		Binary:     bin,
		DockerHost: os.Getenv("DOCKER_HOST"),
	}
	if runtime.GOOS == "linux" {
		if data, err := os.ReadFile("/sys/fs/selinux/enforce"); err == nil && strings.TrimSpace(string(data)) == "1" {
			env.SELinuxSuffix = ",z"
		}
	}
	if strings.Contains(filepath.Base(bin), "podman") {
		env.Rootless = true
		if env.DockerHost == "" {
			env.DockerHost = detectPodmanSocket(ctx, bin)
		}
	}
	return env, nil
}

// SubprocessEnv returns environment variables needed for Podman/Testcontainers execution.
func (c *ContainerEnv) SubprocessEnv() []string {
	env := os.Environ()
	if c.DockerHost != "" {
		env = append(env, "DOCKER_HOST="+c.DockerHost)
	}
	if c.Rootless {
		env = append(env, "TESTCONTAINERS_RYUK_DISABLED=true")
	}
	return env
}

func detectPodmanSocket(ctx context.Context, podmanBin string) string {
	if runtime.GOOS == "linux" {
		if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" {
			sock := filepath.Join(xdg, "podman", "podman.sock")
			if _, err := os.Stat(sock); err == nil {
				return "unix://" + sock
			}
		}
		return ""
	}
	if runtime.GOOS == "darwin" {
		cmd := exec.CommandContext(ctx, podmanBin, "machine", "inspect")
		var out bytes.Buffer
		cmd.Stdout = &out
		if err := cmd.Run(); err == nil {
			var machines []struct {
				Running        bool `json:"Running"`
				ConnectionInfo struct {
					PodmanSocket struct {
						Path string `json:"Path"`
					} `json:"PodmanSocket"`
				} `json:"ConnectionInfo"`
			}
			if json.Unmarshal(out.Bytes(), &machines) == nil && len(machines) > 0 {
				for _, m := range machines {
					if m.Running && m.ConnectionInfo.PodmanSocket.Path != "" {
						return "unix://" + m.ConnectionInfo.PodmanSocket.Path
					}
				}
				for _, m := range machines {
					if m.ConnectionInfo.PodmanSocket.Path != "" {
						return "unix://" + m.ConnectionInfo.PodmanSocket.Path
					}
				}
			}
		}
	}
	return ""
}
