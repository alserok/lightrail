// Package schema compiles JSON Schema documents from configuration and
// validates decoded request bodies against them.
package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const resourceURL = "lightrail://request-schema.json"

// Compile converts a YAML-decoded schema document into a compiled JSON Schema.
// A nil document compiles to nil, which means no validation is applied.
func Compile(raw any) (*jsonschema.Schema, error) {
	if raw == nil {
		return nil, nil
	}

	data, err := json.Marshal(normalize(raw))
	if err != nil {
		return nil, fmt.Errorf("encode schema: %w", err)
	}

	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("parse schema: %w", err)
	}

	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource(resourceURL, doc); err != nil {
		return nil, fmt.Errorf("add schema: %w", err)
	}

	compiled, err := compiler.Compile(resourceURL)
	if err != nil {
		return nil, fmt.Errorf("compile schema: %w", err)
	}
	return compiled, nil
}

// Validate parses body as a single JSON value and validates it against
// compiled. A nil schema accepts any body, including an empty one.
func Validate(compiled *jsonschema.Schema, body []byte) error {
	if compiled == nil {
		return nil
	}

	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()

	var value any
	if err := decoder.Decode(&value); err != nil {
		return fmt.Errorf("request body is not valid JSON: %w", err)
	}

	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("request body contains more than one JSON value")
		}
		return fmt.Errorf("request body is not valid JSON: %w", err)
	}

	if err := compiled.Validate(value); err != nil {
		return err
	}

	return nil
}

// normalize converts YAML decoding shapes into values that encoding/json can
// marshal. yaml.v3 normally already uses map[string]any, but schemas are
// user-supplied and may contain non-string keys.
func normalize(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			out[key] = normalize(item)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			out[fmt.Sprint(key)] = normalize(item)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = normalize(item)
		}
		return out
	default:
		return value
	}
}
