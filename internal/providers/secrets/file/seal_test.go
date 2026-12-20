package file

import (
	"encoding/base64"
	"os"
	"testing"
)

func TestSealRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	keyEnv := "LIGHTRAIL_SEAL_TEST_KEY"
	t.Setenv(keyEnv, base64.StdEncoding.EncodeToString(key))

	plaintext := map[string]string{
		"api-token":   "super-secret-value",
		"db-password": "db-secret",
	}

	encrypted, err := Seal(plaintext, keyEnv, "")
	if err != nil {
		t.Fatalf("Seal() error = %v", err)
	}

	// Write to temp file and read back with NewProvider.
	path := t.TempDir() + "/secrets.enc.json"
	if err := os.WriteFile(path, encrypted, 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	provider, err := NewProvider(path, keyEnv, "")
	if err != nil {
		t.Fatalf("NewProvider() error = %v", err)
	}

	value, err := provider.Get(nil, "api-token")
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if string(value) != "super-secret-value" {
		t.Fatalf("value = %q, want %q", value, "super-secret-value")
	}

	value, err = provider.Get(nil, "db-password")
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if string(value) != "db-secret" {
		t.Fatalf("value = %q, want %q", value, "db-secret")
	}
}

func TestSealRejectsMissingKey(t *testing.T) {
	_, err := Seal(map[string]string{"a": "b"}, "NONEXISTENT_KEY_12345", "")
	if err == nil {
		t.Fatal("Seal() expected error for missing key, got nil")
	}
}
