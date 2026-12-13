package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/rtam-dev/rtam/schemas"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

var (
	schemaCacheMu sync.Mutex
	schemaCache   = map[string]*jsonschema.Schema{}
)

// ValidateJSON validates raw JSON bytes against an embedded schema file in schemas/.
func ValidateJSON(schemaFile string, raw []byte) error {
	sch, err := loadSchema(schemaFile)
	if err != nil {
		return err
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("invalid JSON for %s: %w", schemaFile, err)
	}
	if err := sch.Validate(v); err != nil {
		return fmt.Errorf("schema validation failed (%s): %w", schemaFile, err)
	}
	return nil
}

// ValidateValue marshals any Go value to JSON and validates it against an embedded schema.
func ValidateValue(schemaFile string, val any) error {
	raw, err := json.Marshal(val)
	if err != nil {
		return fmt.Errorf("marshal for %s: %w", schemaFile, err)
	}
	return ValidateJSON(schemaFile, raw)
}

func loadSchema(schemaFile string) (*jsonschema.Schema, error) {
	schemaCacheMu.Lock()
	defer schemaCacheMu.Unlock()

	if sch, ok := schemaCache[schemaFile]; ok {
		return sch, nil
	}

	c := jsonschema.NewCompiler()
	entries, err := schemas.FS.ReadDir(".")
	if err != nil {
		return nil, fmt.Errorf("read embedded schemas: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".schema.json") {
			continue
		}
		data, err := schemas.FS.ReadFile(entry.Name())
		if err != nil {
			return nil, fmt.Errorf("read embedded schema %s: %w", entry.Name(), err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("parse embedded schema %s: %w", entry.Name(), err)
		}
		url := "https://rtam.dev/schemas/" + entry.Name()
		if err := c.AddResource(url, doc); err != nil {
			return nil, fmt.Errorf("register schema resource %s: %w", url, err)
		}
	}

	targetURL := "https://rtam.dev/schemas/" + schemaFile
	sch, err := c.Compile(targetURL)
	if err != nil {
		return nil, fmt.Errorf("compile schema %s: %w", targetURL, err)
	}
	schemaCache[schemaFile] = sch
	return sch, nil
}
