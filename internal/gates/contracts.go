package gates

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
	"gopkg.in/yaml.v3"
)

// SQLMigrationFile represents one parsed SQL migration file passed to Conftest.
type SQLMigrationFile struct {
	Path       string   `json:"path"`
	Raw        string   `json:"raw"`
	Statements []string `json:"statements"`
}

// SplitSQLStatements splits SQL scripts while respecting quotes, comments, and $$ dollar-quoting.
func SplitSQLStatements(sql string) []string {
	var stmts []string
	var cur strings.Builder
	n := len(sql)

	for i := 0; i < n; i++ {
		ch := sql[i]

		// Line comment --
		if ch == '-' && i+1 < n && sql[i+1] == '-' {
			cur.WriteByte(ch)
			i++
			cur.WriteByte(sql[i])
			for i+1 < n && sql[i+1] != '\n' {
				i++
				cur.WriteByte(sql[i])
			}
			continue
		}

		// Block comment /* ... */
		if ch == '/' && i+1 < n && sql[i+1] == '*' {
			cur.WriteByte(ch)
			i++
			cur.WriteByte(sql[i])
			for i+2 < n {
				i++
				cur.WriteByte(sql[i])
				if sql[i] == '*' && sql[i+1] == '/' {
					i++
					cur.WriteByte(sql[i])
					break
				}
			}
			continue
		}

		// Single or double quoted string.
		if ch == '\'' || ch == '"' {
			quote := ch
			cur.WriteByte(ch)
			for i+1 < n {
				i++
				cur.WriteByte(sql[i])
				if sql[i] == quote {
					if i+1 < n && sql[i+1] == quote {
						i++
						cur.WriteByte(sql[i])
						continue
					}
					break
				}
			}
			continue
		}

		// PostgreSQL dollar-quoted block $tag$ ... $tag$
		if ch == '$' {
			if tag, ok := readDollarTag(sql[i:]); ok {
				cur.WriteString(tag)
				i += len(tag) - 1
				endIdx := strings.Index(sql[i+1:], tag)
				if endIdx >= 0 {
					cur.WriteString(sql[i+1 : i+1+endIdx+len(tag)])
					i += endIdx + len(tag)
				} else {
					cur.WriteString(sql[i+1:])
					i = n - 1
				}
				continue
			}
		}

		if ch == ';' {
			if s := strings.TrimSpace(cur.String()); s != "" {
				stmts = append(stmts, s)
			}
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		stmts = append(stmts, s)
	}
	return stmts
}

func readDollarTag(s string) (string, bool) {
	if len(s) < 2 || s[0] != '$' {
		return "", false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if c == '$' {
			return s[:i+1], true
		}
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return "", false
		}
	}
	return "", false
}

// RunSQLMigrationPolicy collects changed .sql migrations and pipes structured JSON to Conftest.
func RunSQLMigrationPolicy(
	ctx context.Context,
	repoRoot, serviceRelDir, policyDir, gateImage string,
	ciMode bool,
	entries []state.ChangedEntry,
	migrationsDir string,
) error {
	if strings.TrimSpace(migrationsDir) == "" {
		return nil
	}
	var payload struct {
		Files []SQLMigrationFile `json:"files"`
	}
	migPrefix := strings.TrimSuffix(filepath.ToSlash(migrationsDir), "/") + "/"
	for _, e := range entries {
		if e.Status == "D" || strings.ToLower(filepath.Ext(e.Path)) != ".sql" {
			continue
		}
		rel := e.Path
		if stripped, ok := config.StripServiceRelDir(e.Path, serviceRelDir); ok {
			rel = stripped
		}
		if !strings.HasPrefix(rel, migPrefix) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(e.Path)))
		if err != nil {
			return err
		}
		payload.Files = append(payload.Files, SQLMigrationFile{
			Path:       rel,
			Raw:        string(raw),
			Statements: SplitSQLStatements(string(raw)),
		})
	}
	if len(payload.Files) == 0 {
		return nil
	}

	resolved, err := ResolveTool(ctx, ToolSpec{Name: "conftest"}, gateImage, ciMode)
	if err != nil {
		return err
	}
	jsonBytes, _ := json.Marshal(payload)

	var cmd *exec.Cmd
	if resolved.Mode == ModeContainer {
		mountOpt := fmt.Sprintf("%s:/policies:ro%s", policyDir, resolved.SELinuxSuffix)
		cmd = exec.CommandContext(ctx, resolved.ContainerRuntime, "run", "--rm", "-i", "-v", mountOpt, resolved.GateImage,
			"conftest", "test", "--parser", "json", "-p", "/policies/sql_migrations.rego", "-")
	} else {
		cmd = exec.CommandContext(ctx, resolved.BinaryPath, "test", "--parser", "json", "-p", filepath.Join(policyDir, "sql_migrations.rego"), "-")
	}
	cmd.Stdin = bytes.NewReader(jsonBytes)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("OPA_POLICY_VIOLATION (sql_migrations): %s", out.String())
	}
	return nil
}

// RunContractDiffs executes oasdiff and buf breaking checks when OpenAPI / Protobuf files changed.
func RunContractDiffs(
	ctx context.Context,
	git *state.GitClient,
	baseSHA, serviceDir, serviceRelDir, gateImage string,
	ciMode bool,
	entries []state.ChangedEntry,
	cfg *config.RepoConfig,
) error {
	if cfg.Contracts.OpenAPI != "" && anyPathMatches(entries, serviceRelDir, cfg.Contracts.OpenAPI) {
		resolved, err := ResolveTool(ctx, ToolSpec{Name: "oasdiff"}, gateImage, ciMode)
		if err != nil {
			return err
		}
		baseBytes, berr := git.ShowFile(ctx, baseSHA, joinServiceRel(serviceRelDir, cfg.Contracts.OpenAPI))
		if berr == nil {
			tmpBase, err := os.CreateTemp("", "rtam-oas-base-*.yaml")
			if err != nil {
				return err
			}
			defer os.Remove(tmpBase.Name())
			_, _ = tmpBase.Write(baseBytes)
			_ = tmpBase.Close()

			curSpec := filepath.Join(serviceDir, filepath.FromSlash(cfg.Contracts.OpenAPI))
			var cmd *exec.Cmd
			if resolved.Mode == ModeContainer {
				mountRepo := fmt.Sprintf("%s:/workspace:ro%s", git.RepoRoot, resolved.SELinuxSuffix)
				mountBase := fmt.Sprintf("%s:/base.yaml:ro%s", tmpBase.Name(), resolved.SELinuxSuffix)
				cmd = exec.CommandContext(ctx, resolved.ContainerRuntime, "run", "--rm", "-v", mountRepo, "-v", mountBase, resolved.GateImage,
					"oasdiff", "breaking", "/base.yaml", "/workspace/"+joinServiceRel(serviceRelDir, cfg.Contracts.OpenAPI), "--fail-on", "ERR")
			} else {
				cmd = exec.CommandContext(ctx, resolved.BinaryPath, "breaking", tmpBase.Name(), curSpec, "--fail-on", "ERR")
			}
			var out bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &out
			if err := cmd.Run(); err != nil {
				return fmt.Errorf("OPENAPI_BREAKING_CHANGE: %s", out.String())
			}
		}
	}

	if cfg.Contracts.ProtoDir != "" && anyPrefixMatches(entries, serviceRelDir, cfg.Contracts.ProtoDir) {
		resolved, err := ResolveTool(ctx, ToolSpec{Name: "buf"}, gateImage, ciMode)
		if err != nil {
			return err
		}
		protoRel := joinServiceRel(serviceRelDir, cfg.Contracts.ProtoDir)
		var cmd *exec.Cmd
		if resolved.Mode == ModeContainer {
			mountRepo := fmt.Sprintf("%s:/workspace:ro%s", git.RepoRoot, resolved.SELinuxSuffix)
			cmd = exec.CommandContext(ctx, resolved.ContainerRuntime, "run", "--rm", "-w", "/workspace", "-v", mountRepo, resolved.GateImage,
				"buf", "breaking", protoRel, "--against", ".git#ref="+baseSHA+",subdir="+protoRel)
		} else {
			cmd = exec.CommandContext(ctx, resolved.BinaryPath, "breaking", protoRel, "--against", ".git#ref="+baseSHA+",subdir="+protoRel)
			cmd.Dir = git.RepoRoot
		}
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("PROTO_BREAKING_CHANGE: %s", out.String())
		}
	}
	return nil
}

// CheckEventSchemasCompatibility runs pure-Go direction-aware async event compatibility checks.
func CheckEventSchemasCompatibility(
	ctx context.Context,
	git *state.GitClient,
	baseSHA, serviceRelDir, eventsDir, mode string,
	entries []state.ChangedEntry,
) error {
	if strings.TrimSpace(eventsDir) == "" {
		return nil
	}
	if mode == "" {
		mode = "backward"
	}
	prefix := strings.TrimSuffix(filepath.ToSlash(eventsDir), "/") + "/"

	for _, e := range entries {
		rel := e.Path
		if stripped, ok := config.StripServiceRelDir(e.Path, serviceRelDir); ok {
			rel = stripped
		}
		if !strings.HasPrefix(rel, prefix) {
			continue
		}
		if e.Status == "D" {
			return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): schema file deleted", rel)
		}
		if e.Status == "A" || e.Status == "U" {
			// Still parse new files to fail closed on malformed schemas.
			raw, err := os.ReadFile(filepath.Join(git.RepoRoot, filepath.FromSlash(e.Path)))
			if err != nil {
				return err
			}
			if _, perr := parseSchemaFile(rel, raw); perr != nil {
				return fmt.Errorf("EVENT_SCHEMA_PARSE_ERROR (%s): %w", rel, perr)
			}
			continue
		}

		oldRel := e.Path
		if e.OldPath != "" {
			oldRel = e.OldPath
		}
		oldBytes, err := git.ShowFile(ctx, baseSHA, oldRel)
		if err != nil {
			return err
		}
		newBytes, err := os.ReadFile(filepath.Join(git.RepoRoot, filepath.FromSlash(e.Path)))
		if err != nil {
			return err
		}

		if err := CompareEventSchemaBytes(rel, oldBytes, newBytes, mode); err != nil {
			return err
		}
	}
	return nil
}

// CompareEventSchemaBytes checks backward/forward/full compatibility between two schema versions.
func CompareEventSchemaBytes(relPath string, oldBytes, newBytes []byte, mode string) error {
	ext := strings.ToLower(filepath.Ext(relPath))
	if ext == ".avsc" {
		oldMap, err := parseSchemaFile(relPath, oldBytes)
		if err != nil {
			return fmt.Errorf("EVENT_SCHEMA_PARSE_ERROR (%s base): %w", relPath, err)
		}
		newMap, err := parseSchemaFile(relPath, newBytes)
		if err != nil {
			return fmt.Errorf("EVENT_SCHEMA_PARSE_ERROR (%s new): %w", relPath, err)
		}
		return compareAvroDirection(relPath, oldMap, newMap, mode)
	}

	oldDoc, err := parseSchemaFile(relPath, oldBytes)
	if err != nil {
		return fmt.Errorf("EVENT_SCHEMA_PARSE_ERROR (%s base): %w", relPath, err)
	}
	newDoc, err := parseSchemaFile(relPath, newBytes)
	if err != nil {
		return fmt.Errorf("EVENT_SCHEMA_PARSE_ERROR (%s new): %w", relPath, err)
	}

	// AsyncAPI YAML/JSON with channels/components.schemas: compare each message schema.
	if isAsyncAPIDoc(oldDoc) || isAsyncAPIDoc(newDoc) {
		oldSchemas := extractAsyncAPISchemas(oldDoc)
		newSchemas := extractAsyncAPISchemas(newDoc)
		for name, osch := range oldSchemas {
			nsch, ok := newSchemas[name]
			if !ok {
				return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): schema %q removed", relPath, name)
			}
			if err := compareJSONSchemaDirection(relPath+":"+name, osch, nsch, oldDoc, newDoc, mode); err != nil {
				return err
			}
		}
		return nil
	}

	return compareJSONSchemaDirection(relPath, oldDoc, newDoc, oldDoc, newDoc, mode)
}

func compareJSONSchemaDirection(ctxName string, oldSch, newSch, oldRoot, newRoot map[string]any, mode string) error {
	switch mode {
	case "backward":
		return checkJSONSchemaBackward(ctxName, oldSch, newSch, oldRoot, newRoot, map[string]bool{})
	case "forward":
		return checkJSONSchemaBackward(ctxName+" [forward]", newSch, oldSch, newRoot, oldRoot, map[string]bool{})
	case "full":
		if err := checkJSONSchemaBackward(ctxName, oldSch, newSch, oldRoot, newRoot, map[string]bool{}); err != nil {
			return err
		}
		return checkJSONSchemaBackward(ctxName+" [forward]", newSch, oldSch, newRoot, oldRoot, map[string]bool{})
	default:
		return fmt.Errorf("unsupported events_compatibility_mode %q", mode)
	}
}

// checkJSONSchemaBackward verifies that a consumer using `newSch` can safely read data produced with `oldSch`.
func checkJSONSchemaBackward(ctxName string, oldSch, newSch, oldRoot, newRoot map[string]any, seen map[string]bool) error {
	oldFlat, err := flattenJSONSchema(oldSch, oldRoot, map[string]bool{})
	if err != nil {
		return err
	}
	newFlat, err := flattenJSONSchema(newSch, newRoot, map[string]bool{})
	if err != nil {
		return err
	}

	for _, unsupported := range []string{"if", "then", "else", "not", "patternProperties"} {
		if _, ok := oldFlat[unsupported]; ok {
			return fmt.Errorf("UNSUPPORTED_SCHEMA_CONSTRUCT (%s): %q is not supported", ctxName, unsupported)
		}
		if _, ok := newFlat[unsupported]; ok {
			return fmt.Errorf("UNSUPPORTED_SCHEMA_CONSTRUCT (%s): %q is not supported", ctxName, unsupported)
		}
	}

	if seen[ctxName] {
		return nil
	}
	seen[ctxName] = true

	// Check union variants (oneOf / anyOf).
	if oldAlts, ok := extractSchemaSlice(oldFlat, "oneOf", "anyOf"); ok {
		newAlts, nok := extractSchemaSlice(newFlat, "oneOf", "anyOf")
		if !nok || len(newAlts) < len(oldAlts) {
			return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): union variants removed or narrowed", ctxName)
		}
		for i, oa := range oldAlts {
			if err := checkJSONSchemaBackward(fmt.Sprintf("%s[alt%d]", ctxName, i), oa, newAlts[i], oldRoot, newRoot, seen); err != nil {
				return err
			}
		}
	}

	// Check type compatibility.
	oldType := strVal(oldFlat["type"])
	newType := strVal(newFlat["type"])
	if oldType != "" && newType != "" && oldType != newType {
		if !(oldType == "integer" && newType == "number") {
			return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): incompatible type change %q -> %q", ctxName, oldType, newType)
		}
	}

	// Check enum compatibility (cannot remove enum values or constrain a previously unconstrained field).
	oldEnums, oldHasEnum := toStringSet(oldFlat["enum"])
	newEnums, newHasEnum := toStringSet(newFlat["enum"])
	if !oldHasEnum && newHasEnum && len(newEnums) > 0 {
		return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): new enum constraint added", ctxName)
	}
	if oldHasEnum && newHasEnum {
		for ev := range oldEnums {
			if !newEnums[ev] {
				return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): enum value %q removed", ctxName, ev)
			}
		}
	}

	// Check bounds tightening.
	if err := checkBounds(ctxName, oldFlat, newFlat); err != nil {
		return err
	}

	// Check additionalProperties tightening (true -> false).
	if apNew, ok := newFlat["additionalProperties"].(bool); ok && !apNew {
		if apOld, ok := oldFlat["additionalProperties"].(bool); !ok || apOld {
			return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): additionalProperties tightened to false", ctxName)
		}
	}

	// Check required: ANY newly added required field is ALWAYS backward-breaking (even with default).
	oldReq := toRequiredSet(oldFlat["required"])
	newReq := toRequiredSet(newFlat["required"])
	for reqField := range newReq {
		if !oldReq[reqField] {
			return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): newly required field %q added", ctxName, reqField)
		}
	}

	// Check properties in deterministic sorted order: cannot remove existing properties, recurse on surviving properties.
	oldProps, _ := oldFlat["properties"].(map[string]any)
	newProps, _ := newFlat["properties"].(map[string]any)
	propNames := make([]string, 0, len(oldProps))
	for propName := range oldProps {
		propNames = append(propNames, propName)
	}
	sort.Strings(propNames)
	for _, propName := range propNames {
		opRaw := oldProps[propName]
		npRaw, exists := newProps[propName]
		if !exists {
			return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): property %q removed", ctxName, propName)
		}
		op, ok1 := opRaw.(map[string]any)
		np, ok2 := npRaw.(map[string]any)
		if ok1 && ok2 {
			if err := checkJSONSchemaBackward(ctxName+"."+propName, op, np, oldRoot, newRoot, seen); err != nil {
				return err
			}
		}
	}

	// Recurse into array items.
	if oi, ok1 := oldFlat["items"].(map[string]any); ok1 {
		if ni, ok2 := newFlat["items"].(map[string]any); ok2 {
			if err := checkJSONSchemaBackward(ctxName+"[]", oi, ni, oldRoot, newRoot, seen); err != nil {
				return err
			}
		}
	}

	return nil
}

func flattenJSONSchema(sch, root map[string]any, refSeen map[string]bool) (map[string]any, error) {
	if refStr, ok := sch["$ref"].(string); ok && refStr != "" {
		if !strings.HasPrefix(refStr, "#/") {
			return nil, fmt.Errorf("UNSUPPORTED_SCHEMA_CONSTRUCT: external $ref %q is not supported", refStr)
		}
		if refSeen[refStr] {
			return sch, nil
		}
		refSeen[refStr] = true
		target, err := resolveLocalRef(root, refStr)
		if err != nil {
			return nil, err
		}
		return flattenJSONSchema(target, root, refSeen)
	}

	merged := make(map[string]any, len(sch))
	for k, v := range sch {
		merged[k] = v
	}

	if allOfRaw, ok := sch["allOf"].([]any); ok {
		props := map[string]any{}
		if existing, ok := merged["properties"].(map[string]any); ok {
			for k, v := range existing {
				props[k] = v
			}
		}
		reqSet := toRequiredSet(merged["required"])
		for _, subRaw := range allOfRaw {
			subMap, ok := subRaw.(map[string]any)
			if !ok {
				continue
			}
			subFlat, err := flattenJSONSchema(subMap, root, refSeen)
			if err != nil {
				return nil, err
			}
			if subProps, ok := subFlat["properties"].(map[string]any); ok {
				for k, v := range subProps {
					props[k] = v
				}
			}
			for r := range toRequiredSet(subFlat["required"]) {
				reqSet[r] = true
			}
			if t := strVal(subFlat["type"]); t != "" && strVal(merged["type"]) == "" {
				merged["type"] = t
			}
		}
		if len(props) > 0 {
			merged["properties"] = props
		}
		if len(reqSet) > 0 {
			var reqList []any
			for r := range reqSet {
				reqList = append(reqList, r)
			}
			merged["required"] = reqList
		}
	}
	return merged, nil
}

func resolveLocalRef(root map[string]any, ref string) (map[string]any, error) {
	parts := strings.Split(strings.TrimPrefix(ref, "#/"), "/")
	var cur any = root
	for _, p := range parts {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("EVENT_SCHEMA_PARSE_ERROR: cannot resolve $ref %q", ref)
		}
		next, exists := m[p]
		if !exists {
			return nil, fmt.Errorf("EVENT_SCHEMA_PARSE_ERROR: $ref target %q not found", ref)
		}
		cur = next
	}
	res, ok := cur.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("EVENT_SCHEMA_PARSE_ERROR: $ref %q is not an object", ref)
	}
	return res, nil
}

func compareAvroDirection(ctxName string, oldSch, newSch map[string]any, mode string) error {
	switch mode {
	case "backward":
		return checkAvroReaderWriter(ctxName, oldSch, newSch)
	case "forward":
		return checkAvroReaderWriter(ctxName+" [forward]", newSch, oldSch)
	case "full":
		if err := checkAvroReaderWriter(ctxName, oldSch, newSch); err != nil {
			return err
		}
		return checkAvroReaderWriter(ctxName+" [forward]", newSch, oldSch)
	default:
		return fmt.Errorf("unsupported events_compatibility_mode %q", mode)
	}
}

func checkAvroReaderWriter(ctxName string, writer, reader map[string]any) error {
	if strVal(writer["type"]) == "enum" && strVal(reader["type"]) == "enum" {
		rSyms, _ := toStringSet(reader["symbols"])
		wSyms, _ := toStringSet(writer["symbols"])
		for sym := range wSyms {
			if !rSyms[sym] {
				return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): Avro enum symbol %q removed", ctxName, sym)
			}
		}
		return nil
	}

	wFields := avroFieldsByName(writer["fields"])
	rFields := avroFieldsByName(reader["fields"])

	// Every field in reader must either exist in writer (or match alias) or have a default.
	for rName, rf := range rFields {
		wf, ok := findAvroWriterField(rName, rf, wFields)
		if !ok {
			if _, hasDefault := rf["default"]; !hasDefault {
				return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): new Avro field %q lacks default", ctxName, rName)
			}
			continue
		}
		if !avroTypesCompatible(ctxName+"."+rName, wf["type"], rf["type"]) {
			return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): incompatible Avro type change on field %q", ctxName, rName)
		}
	}
	return nil
}

func avroFieldsByName(raw any) map[string]map[string]any {
	out := map[string]map[string]any{}
	arr, _ := raw.([]any)
	for _, item := range arr {
		if m, ok := item.(map[string]any); ok {
			if name := strVal(m["name"]); name != "" {
				out[name] = m
			}
		}
	}
	return out
}

func findAvroWriterField(rName string, rf map[string]any, wFields map[string]map[string]any) (map[string]any, bool) {
	if wf, ok := wFields[rName]; ok {
		return wf, true
	}
	if aliases, ok := rf["aliases"].([]any); ok {
		for _, a := range aliases {
			if wf, ok := wFields[strVal(a)]; ok {
				return wf, true
			}
		}
	}
	return nil, false
}

func avroTypesCompatible(ctxName string, wType, rType any) bool {
	ws := strVal(wType)
	rs := strVal(rType)
	if ws != "" && rs != "" {
		if ws == rs {
			return true
		}
		promotions := map[string][]string{
			"int":    {"long", "float", "double"},
			"long":   {"float", "double"},
			"float":  {"double"},
			"string": {"bytes"},
			"bytes":  {"string"},
		}
		for _, allowed := range promotions[ws] {
			if rs == allowed {
				return true
			}
		}
		return false
	}
	if wm, ok1 := wType.(map[string]any); ok1 {
		if rm, ok2 := rType.(map[string]any); ok2 {
			wt := strVal(wm["type"])
			rt := strVal(rm["type"])
			if wt != rt {
				return false
			}
			switch wt {
			case "record", "enum":
				return checkAvroReaderWriter(ctxName, wm, rm) == nil
			case "array":
				return avroTypesCompatible(ctxName+"[]", wm["items"], rm["items"])
			case "map":
				return avroTypesCompatible(ctxName+"{}", wm["values"], rm["values"])
			}
		}
	}
	// Union types (slices) or identical nested structures.
	wb, _ := json.Marshal(wType)
	rb, _ := json.Marshal(rType)
	return string(wb) == string(rb)
}

func checkBounds(ctxName string, oldSch, newSch map[string]any) error {
	if oMax, ok := floatVal(oldSch["maxLength"]); ok {
		if nMax, ok := floatVal(newSch["maxLength"]); ok && nMax < oMax {
			return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): maxLength tightened (%.0f -> %.0f)", ctxName, oMax, nMax)
		}
	}
	if oMin, ok := floatVal(oldSch["minLength"]); ok {
		if nMin, ok := floatVal(newSch["minLength"]); ok && nMin > oMin {
			return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): minLength raised (%.0f -> %.0f)", ctxName, oMin, nMin)
		}
	}
	if oMax, ok := floatVal(oldSch["maximum"]); ok {
		if nMax, ok := floatVal(newSch["maximum"]); ok && nMax < oMax {
			return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): maximum lowered (%v -> %v)", ctxName, oMax, nMax)
		}
	}
	if oMin, ok := floatVal(oldSch["minimum"]); ok {
		if nMin, ok := floatVal(newSch["minimum"]); ok && nMin > oMin {
			return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): minimum raised (%v -> %v)", ctxName, oMin, nMin)
		}
	}
	return nil
}

func parseSchemaFile(relPath string, raw []byte) (map[string]any, error) {
	ext := strings.ToLower(filepath.Ext(relPath))
	if ext == ".yaml" || ext == ".yml" {
		var generic any
		if err := yaml.Unmarshal(raw, &generic); err != nil {
			return nil, err
		}
		jsonBytes, err := json.Marshal(generic)
		if err != nil {
			return nil, err
		}
		var m map[string]any
		if err := json.Unmarshal(jsonBytes, &m); err != nil {
			return nil, err
		}
		return m, nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("empty schema object")
	}
	return m, nil
}

func isAsyncAPIDoc(m map[string]any) bool {
	_, hasAsync := m["asyncapi"]
	return hasAsync
}

func extractAsyncAPISchemas(doc map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	if comps, ok := doc["components"].(map[string]any); ok {
		if schemas, ok := comps["schemas"].(map[string]any); ok {
			for k, v := range schemas {
				if sm, ok := v.(map[string]any); ok {
					out[k] = sm
				}
			}
		}
	}
	if channels, ok := doc["channels"].(map[string]any); ok {
		for chName, chRaw := range channels {
			ch, ok := chRaw.(map[string]any)
			if !ok {
				continue
			}
			for _, op := range []string{"publish", "subscribe"} {
				opMap, ok := ch[op].(map[string]any)
				if !ok {
					continue
				}
				if msg, ok := opMap["message"].(map[string]any); ok {
					if payload, ok := msg["payload"].(map[string]any); ok {
						out[fmt.Sprintf("channel:%s.%s", chName, op)] = payload
					}
				}
			}
			if msgs, ok := ch["messages"].(map[string]any); ok {
				for mName, mRaw := range msgs {
					if msg, ok := mRaw.(map[string]any); ok {
						if payload, ok := msg["payload"].(map[string]any); ok {
							out[fmt.Sprintf("channel:%s.messages.%s", chName, mName)] = payload
						}
					}
				}
			}
		}
	}
	return out
}

func extractSchemaSlice(m map[string]any, keys ...string) ([]map[string]any, bool) {
	for _, k := range keys {
		if arr, ok := m[k].([]any); ok {
			var res []map[string]any
			for _, it := range arr {
				if sm, ok := it.(map[string]any); ok {
					res = append(res, sm)
				}
			}
			return res, true
		}
	}
	return nil, false
}

func toRequiredSet(raw any) map[string]bool {
	out := map[string]bool{}
	arr, _ := raw.([]any)
	for _, v := range arr {
		if s := strVal(v); s != "" {
			out[s] = true
		}
	}
	return out
}

func toStringSet(raw any) (map[string]bool, bool) {
	arr, ok := raw.([]any)
	if !ok {
		return nil, false
	}
	out := map[string]bool{}
	for _, v := range arr {
		out[fmt.Sprint(v)] = true
	}
	return out, true
}

func strVal(v any) string {
	s, _ := v.(string)
	return s
}

func floatVal(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int:
		return float64(x), true
	default:
		return 0, false
	}
}

func anyPathMatches(entries []state.ChangedEntry, serviceRelDir, target string) bool {
	t := strings.TrimPrefix(filepath.ToSlash(target), "./")
	for _, e := range entries {
		rel := e.Path
		if stripped, ok := config.StripServiceRelDir(e.Path, serviceRelDir); ok {
			rel = stripped
		}
		if rel == t {
			return true
		}
	}
	return false
}

func anyPrefixMatches(entries []state.ChangedEntry, serviceRelDir, prefix string) bool {
	p := strings.TrimSuffix(strings.TrimPrefix(filepath.ToSlash(prefix), "./"), "/") + "/"
	for _, e := range entries {
		rel := e.Path
		if stripped, ok := config.StripServiceRelDir(e.Path, serviceRelDir); ok {
			rel = stripped
		}
		if strings.HasPrefix(rel, p) {
			return true
		}
	}
	return false
}

func joinServiceRel(serviceRelDir, rel string) string {
	svc := strings.TrimSuffix(strings.TrimPrefix(filepath.ToSlash(serviceRelDir), "./"), "/")
	r := strings.TrimPrefix(filepath.ToSlash(rel), "./")
	if svc == "" || svc == "." {
		return r
	}
	return svc + "/" + r
}
