package config

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
)

// ServiceProfile holds the deterministically detected service type and exposed surfaces.
type ServiceProfile struct {
	Type              string
	ExposedSurfaces   []string
	Reason            string
	NeedsConfirmation bool
}

// DetectServiceProfile inspects repository manifests and source markers to choose smart
// defaults for service.type and service.exposed_surfaces without LLM discretion.
func DetectServiceProfile(serviceDir, stack string) ServiceProfile {
	hasHTTP, httpReason := detectHTTPSurface(serviceDir, stack)
	hasGRPC, grpcReason := detectGRPCSurface(serviceDir, stack)

	switch {
	case hasHTTP && hasGRPC:
		return ServiceProfile{
			Type: "http-api", ExposedSurfaces: []string{"http", "grpc"},
			Reason: httpReason + "; " + grpcReason,
		}
	case hasHTTP:
		return ServiceProfile{
			Type: "http-api", ExposedSurfaces: []string{"http"},
			Reason: httpReason,
		}
	case hasGRPC:
		return ServiceProfile{
			Type: "grpc-api", ExposedSurfaces: []string{"grpc"},
			Reason: grpcReason,
		}
	case hasCLIMarker(serviceDir, stack):
		return ServiceProfile{
			Type: "cli", ExposedSurfaces: []string{"none"},
			Reason: "CLI entrypoint detected with no HTTP/gRPC server markers",
		}
	case hasWorkerMarker(serviceDir):
		return ServiceProfile{
			Type: "worker", ExposedSurfaces: []string{"none"},
			Reason:            "worker/consumer file marker detected with no HTTP/gRPC/CLI server markers; confirm profile",
			NeedsConfirmation: true,
		}
	case hasLibraryMarker(serviceDir, stack):
		return ServiceProfile{
			Type: "library", ExposedSurfaces: []string{"none"},
			Reason:            "library package detected with no HTTP/gRPC/CLI entrypoint; confirm profile",
			NeedsConfirmation: true,
		}
	default:
		return ServiceProfile{
			Type:              "http-api",
			ExposedSurfaces:   []string{"http"},
			Reason:            "no known HTTP/gRPC/CLI markers detected; defaulted fail-closed pending user/LLM confirmation",
			NeedsConfirmation: true,
		}
	}
}

func hasWorkerMarker(serviceDir string) bool {
	for _, rel := range []string{"worker.go", "consumer.go", "worker.py", "consumer.py", "src/worker.ts", "src/consumer.ts"} {
		if info, err := os.Stat(filepath.Join(serviceDir, filepath.FromSlash(rel))); err == nil && !info.IsDir() {
			return true
		}
	}
	return false
}

func hasLibraryMarker(serviceDir, stack string) bool {
	if stack != "go" {
		return false
	}
	if _, err := os.Stat(filepath.Join(serviceDir, "main.go")); err == nil {
		return false
	}
	matches, err := filepath.Glob(filepath.Join(serviceDir, "*.go"))
	return err == nil && len(matches) > 0
}

// ProfileImpact describes how a service profile changes RTAM verification gates.
type ProfileImpact struct {
	Type            string   `json:"type"`
	ExposedSurfaces []string `json:"exposed_surfaces"`
	DAST            string   `json:"dast"`
	Contracts       string   `json:"contracts"`
	Notes           string   `json:"notes"`
}

// ServiceProfileGuidance returns inspected framework markers for stack and gate impacts for all 5 profiles.
func ServiceProfileGuidance(stack string) ([]string, []ProfileImpact) {
	var markers []string
	httpM := httpMarkersForStack(stack)
	if len(httpM.files) > 0 {
		markers = append(markers, "HTTP markers in "+strings.Join(httpM.files, "/"))
	}
	if stack == "go" {
		markers = append(markers, "Go HTTP server AST calls (ListenAndServe/http.Server)")
	}
	grpcM := grpcMarkersForStack(stack)
	if len(grpcM.files) > 0 {
		markers = append(markers, "gRPC markers in "+strings.Join(grpcM.files, "/")+" and *.proto files")
	}
	markers = append(markers, cliMarkerDescription(stack))

	impacts := []ProfileImpact{
		{Type: "http-api", ExposedSurfaces: []string{"http"}, DAST: "ACTIVE (Tier 2/CI)", Contracts: "OpenAPI/SQL/events", Notes: "Requires dast.compose_file or dast.dockerfile and health_url on Tier 2/CI."},
		{Type: "grpc-api", ExposedSurfaces: []string{"grpc"}, DAST: "SKIPPED (no HTTP surface)", Contracts: "Proto/SQL/events", Notes: "Runs buf breaking-change checks on proto_dir."},
		{Type: "cli", ExposedSurfaces: []string{"none"}, DAST: "SKIPPED", Contracts: "SQL/events if present", Notes: "Best for command-line tools and binaries with no network listener."},
		{Type: "worker", ExposedSurfaces: []string{"none"}, DAST: "SKIPPED", Contracts: "SQL/events if present", Notes: "Best for background queue consumers and scheduled jobs."},
		{Type: "library", ExposedSurfaces: []string{"none"}, DAST: "SKIPPED", Contracts: "Optional", Notes: "Best for shared packages and SDKs with no runtime service."},
	}
	return markers, impacts
}

func cliMarkerDescription(stack string) string {
	switch stack {
	case "go":
		return "CLI marker: cmd/ directory"
	case "python":
		return "CLI markers: [project.scripts], typer, or click in pyproject.toml"
	case "dotnet":
		return "CLI marker: <OutputType>Exe</OutputType> in *.csproj"
	case "typescript":
		return "CLI marker: \"bin\" field in package.json"
	default:
		return "CLI markers: none configured for stack " + stack
	}
}

// OverrideServiceProfile applies an explicit --type override from `rtam init`.
func OverrideServiceProfile(override string) (ServiceProfile, bool) {
	switch strings.ToLower(strings.TrimSpace(override)) {
	case "http-api":
		return ServiceProfile{Type: "http-api", ExposedSurfaces: []string{"http"}, Reason: "explicit --type=http-api"}, true
	case "grpc-api":
		return ServiceProfile{Type: "grpc-api", ExposedSurfaces: []string{"grpc"}, Reason: "explicit --type=grpc-api"}, true
	case "cli":
		return ServiceProfile{Type: "cli", ExposedSurfaces: []string{"none"}, Reason: "explicit --type=cli"}, true
	case "worker":
		return ServiceProfile{Type: "worker", ExposedSurfaces: []string{"none"}, Reason: "explicit --type=worker"}, true
	case "library":
		return ServiceProfile{Type: "library", ExposedSurfaces: []string{"none"}, Reason: "explicit --type=library"}, true
	default:
		return ServiceProfile{}, false
	}
}

// ApplyServiceProfileToTemplate rewrites service.type and service.exposed_surfaces in a starter template YAML.
func ApplyServiceProfileToTemplate(raw []byte, profile ServiceProfile) []byte {
	surfaces := make([]string, len(profile.ExposedSurfaces))
	for i, s := range profile.ExposedSurfaces {
		surfaces[i] = `"` + s + `"`
	}
	surfaceLine := "  exposed_surfaces: [" + strings.Join(surfaces, ", ") + "]"
	typeLine := "  type: " + profile.Type
	lines := strings.Split(string(raw), "\n")
	inService := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") && trimmed != "" {
			inService = trimmed == "service:"
			continue
		}
		if !inService {
			continue
		}
		if strings.HasPrefix(trimmed, "type:") {
			lines[i] = typeLine
		} else if strings.HasPrefix(trimmed, "exposed_surfaces:") {
			lines[i] = surfaceLine
		}
	}
	return []byte(strings.Join(lines, "\n"))
}

// ApplyGateImagesToTemplate updates or leaves commented the top-level gate_images block in a starter template YAML.
// Empty fields leave gate_images commented so RTAM automatically tracks ghcr.io/vrajeshshah/rtam-gates-<role>:<rtam version>.
func ApplyGateImagesToTemplate(raw []byte, imgs GateImagesConfig) []byte {
	core := strings.TrimSpace(imgs.Core)
	dast := strings.TrimSpace(imgs.DAST)
	ui := strings.TrimSpace(imgs.UI)
	block := `# gate_images:  # optional pinned version tags (e.g. :2.0.0) or @sha256 digests for --ci; omitted uses ghcr.io/vrajeshshah/rtam-gates-{core,dast,ui}:<rtam version>`
	if core != "" || dast != "" || ui != "" {
		lines := []string{"gate_images:"}
		if core != "" {
			lines = append(lines, `  core: "`+core+`"`)
		}
		if dast != "" {
			lines = append(lines, `  dast: "`+dast+`"`)
		}
		if ui != "" {
			lines = append(lines, `  ui: "`+ui+`"`)
		}
		block = strings.Join(lines, "\n")
	}
	lines := strings.Split(string(raw), "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "gate_images:") || strings.HasPrefix(line, "# gate_images:") ||
			strings.HasPrefix(line, "gate_image:") || strings.HasPrefix(line, "# gate_image:") {
			lines[i] = block
			return []byte(strings.Join(lines, "\n"))
		}
	}
	return raw
}

func detectHTTPSurface(serviceDir, stack string) (bool, string) {
	markers := httpMarkersForStack(stack)
	for _, mf := range markers.files {
		content := readLowerFileOrGlob(serviceDir, mf)
		if content == "" {
			continue
		}
		for _, tok := range markers.tokens {
			if strings.Contains(content, tok) {
				return true, "found " + tok + " in " + mf
			}
		}
	}
	if stack == "go" && dirContainsGoHTTPServer(serviceDir) {
		return true, "found Go HTTP server call (ListenAndServe/http.Server)"
	}
	return false, ""
}

type stackMarkers struct {
	files  []string
	tokens []string
}

func httpMarkersForStack(stack string) stackMarkers {
	switch stack {
	case "go":
		return stackMarkers{
			files:  []string{"go.mod"},
			tokens: []string{"github.com/gin-gonic/gin", "github.com/go-chi/chi", "github.com/labstack/echo", "github.com/gofiber/fiber", "github.com/gorilla/mux", "connectrpc.com/connect"},
		}
	case "python":
		return stackMarkers{
			files:  []string{"pyproject.toml", "requirements.txt", "setup.py"},
			tokens: []string{"fastapi", "flask", "django", "starlette", "sanic", "tornado", "aiohttp"},
		}
	case "dotnet":
		return stackMarkers{
			files:  []string{"*.csproj"},
			tokens: []string{"microsoft.net.sdk.web", "microsoft.aspnetcore"},
		}
	case "java":
		return stackMarkers{
			files:  []string{"pom.xml", "build.gradle", "build.gradle.kts"},
			tokens: []string{"spring-boot-starter-web", "spring-boot-starter-webflux", "quarkus-resteasy", "quarkus-rest", "micronaut-http-server", "jakarta.ws.rs"},
		}
	case "typescript":
		return stackMarkers{
			files:  []string{"package.json"},
			tokens: []string{`"hono"`, `"express"`, `"fastify"`, `"@nestjs/core"`, `"next"`, `"@sveltejs/kit"`, `"koa"`, `"@hapi/hapi"`, `"wrangler"`},
		}
	default:
		return stackMarkers{}
	}
}

func detectGRPCSurface(serviceDir, stack string) (bool, string) {
	markers := grpcMarkersForStack(stack)
	for _, mf := range markers.files {
		content := readLowerFileOrGlob(serviceDir, mf)
		if content == "" {
			continue
		}
		for _, tok := range markers.tokens {
			if strings.Contains(content, tok) {
				return true, "found gRPC dependency " + tok + " in " + mf
			}
		}
	}
	if hasProtoFiles(serviceDir) {
		return true, "found .proto contract files"
	}
	return false, ""
}

func grpcMarkersForStack(stack string) stackMarkers {
	switch stack {
	case "go":
		return stackMarkers{files: []string{"go.mod"}, tokens: []string{"google.golang.org/grpc"}}
	case "python":
		return stackMarkers{files: []string{"pyproject.toml", "requirements.txt", "setup.py"}, tokens: []string{"grpcio"}}
	case "dotnet":
		return stackMarkers{files: []string{"*.csproj"}, tokens: []string{"grpc.aspnetcore"}}
	case "java":
		return stackMarkers{files: []string{"pom.xml", "build.gradle", "build.gradle.kts"}, tokens: []string{"io.grpc"}}
	case "typescript":
		return stackMarkers{files: []string{"package.json"}, tokens: []string{`"@grpc/grpc-js"`}}
	default:
		return stackMarkers{}
	}
}

func hasCLIMarker(serviceDir, stack string) bool {
	switch stack {
	case "go":
		entries, err := os.ReadDir(filepath.Join(serviceDir, "cmd"))
		return err == nil && len(entries) > 0
	case "python":
		c := readLowerFileOrGlob(serviceDir, "pyproject.toml")
		return strings.Contains(c, "[project.scripts]") || strings.Contains(c, "typer") || strings.Contains(c, "click")
	case "dotnet":
		return strings.Contains(readLowerFileOrGlob(serviceDir, "*.csproj"), "<outputtype>exe</outputtype>")
	case "typescript":
		return strings.Contains(readLowerFileOrGlob(serviceDir, "package.json"), `"bin"`)
	default:
		return false
	}
}

func dirContainsGoHTTPServer(serviceDir string) bool {
	found := false
	_ = filepath.WalkDir(serviceDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || found {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "vendor" || name == "evals" || name == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if fileHasGoHTTPServer(path) {
			found = true
		}
		return nil
	})
	return found
}

// fileHasGoHTTPServer parses Go AST so string literals and comments (e.g. detectors/docs)
// never cause false-positive http-api classification.
func fileHasGoHTTPServer(path string) bool {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		return false
	}
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		if found || n == nil {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "http" &&
					(sel.Sel.Name == "ListenAndServe" || sel.Sel.Name == "ListenAndServeTLS") {
					found = true
					return false
				}
			}
		}
		if lit, ok := n.(*ast.CompositeLit); ok {
			if sel, ok := lit.Type.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "http" && sel.Sel.Name == "Server" {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

func hasProtoFiles(serviceDir string) bool {
	found := false
	_ = filepath.WalkDir(serviceDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || found {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "vendor" || name == "node_modules" || name == "evals" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(strings.ToLower(path), ".proto") {
			found = true
		}
		return nil
	})
	return found
}

func readLowerFileOrGlob(dir, pattern string) string {
	if !strings.ContainsAny(pattern, "*?") {
		raw, err := os.ReadFile(filepath.Join(dir, pattern))
		if err != nil {
			return ""
		}
		return strings.ToLower(string(raw))
	}
	matches, err := filepath.Glob(filepath.Join(dir, pattern))
	if err != nil || len(matches) == 0 {
		return ""
	}
	var b strings.Builder
	for _, m := range matches {
		if raw, rerr := os.ReadFile(m); rerr == nil {
			b.WriteString(strings.ToLower(string(raw)))
			b.WriteByte('\n')
		}
	}
	return b.String()
}
