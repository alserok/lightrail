package file

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestProviderDecryptsNamedSecrets(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	keyEnv := "LIGHTRAIL_FILE_TEST_KEY"
	t.Setenv(keyEnv, base64.StdEncoding.EncodeToString(key))

	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	name := "api-token"
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	sealed := aead.Seal(nonce, nonce, []byte("secret-value"), []byte(name))
	payload, err := json.Marshal(map[string]string{name: base64.StdEncoding.EncodeToString(sealed)})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "secrets.json")
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	provider, err := NewProvider(path, keyEnv, "")
	if err != nil {
		t.Fatalf("NewProvider() error = %v", err)
	}
	value, err := provider.Get(t.Context(), name)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if string(value) != "secret-value" {
		t.Fatalf("Get() = %q", value)
	}
}

func TestProviderRejectsWrongKey(t *testing.T) {
	key := make([]byte, 32)
	t.Setenv("LIGHTRAIL_FILE_TEST_KEY", base64.StdEncoding.EncodeToString(key))
	payload, err := json.Marshal(map[string]string{"api-token": base64.StdEncoding.EncodeToString(make([]byte, 32))})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "secrets.json")
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewProvider(path, "LIGHTRAIL_FILE_TEST_KEY", ""); err == nil {
		t.Fatal("NewProvider() error = nil, want authentication failure")
	}
}
