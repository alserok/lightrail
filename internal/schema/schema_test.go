package schema

import (
	"strings"
	"testing"
)

func TestCompileNilMeansNoValidation(t *testing.T) {
	compiled, err := Compile(nil)
	if err != nil {
		t.Fatalf("Compile(nil) error = %v", err)
	}
	if compiled != nil {
		t.Fatalf("Compile(nil) = %#v, want nil", compiled)
	}
	if err := Validate(nil, []byte("not json")); err != nil {
		t.Fatalf("Validate(nil) error = %v", err)
	}
}

func TestCompileAndValidate(t *testing.T) {
	compiled, err := Compile(map[string]any{
		"type":     "object",
		"required": []any{"repo"},
		"properties": map[string]any{
			"repo": map[string]any{"type": "string"},
		},
	})
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}

	if err := Validate(compiled, []byte(`{"repo":"acme/api"}`)); err != nil {
		t.Fatalf("Validate(valid) error = %v", err)
	}
	if err := Validate(compiled, []byte(`{"repo":42}`)); err == nil {
		t.Fatal("Validate(invalid type) error = nil")
	}
	if err := Validate(compiled, []byte(`{}`)); err == nil {
		t.Fatal("Validate(missing required) error = nil")
	}
}

func TestValidateRejectsInvalidJSON(t *testing.T) {
	compiled, err := Compile(map[string]any{"type": "object"})
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}

	for name, body := range map[string]string{
		"empty":      "",
		"garbage":    "not json",
		"two values": `{"a":1}{"b":2}`,
	} {
		t.Run(name, func(t *testing.T) {
			if err := Validate(compiled, []byte(body)); err == nil {
				t.Fatal("Validate() error = nil")
			}
		})
	}
}

func TestValidatePreservesNumbers(t *testing.T) {
	compiled, err := Compile(map[string]any{
		"type": "object",
		"properties": map[string]any{
			"count": map[string]any{"type": "integer", "minimum": 1},
		},
	})
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}

	if err := Validate(compiled, []byte(`{"count":9007199254740993}`)); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	if err := Validate(compiled, []byte(`{"count":0}`)); err == nil {
		t.Fatal("Validate(minimum) error = nil")
	}
}

func TestCompileRejectsInvalidSchema(t *testing.T) {
	if _, err := Compile(map[string]any{"type": "not-a-type"}); err == nil {
		t.Fatal("Compile() error = nil for invalid schema")
	}
}

func TestCompileBooleanSchema(t *testing.T) {
	compiled, err := Compile(false)
	if err != nil {
		t.Fatalf("Compile(false) error = %v", err)
	}
	if err := Validate(compiled, []byte(`{}`)); err == nil || !strings.Contains(err.Error(), "false") {
		t.Fatalf("Validate(false schema) error = %v, want rejection", err)
	}
}

func TestNormalizeNonStringKeys(t *testing.T) {
	got := normalize(map[any]any{1: map[any]any{"x": []any{2}}})
	m, ok := got.(map[string]any)
	if !ok {
		t.Fatalf("normalize() = %T, want map[string]any", got)
	}
	if _, ok := m["1"]; !ok {
		t.Fatalf("normalize() = %#v, want key \"1\"", m)
	}
}
