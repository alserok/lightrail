package file

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// Provider reads a JSON object of AES-256-GCM encrypted values from disk.
// The file shape is {"name":"base64(nonce || ciphertext)"}.
type Provider struct {
	values map[string][]byte
}

func NewProvider(path, keyEnv, keyFile string) (*Provider, error) {
	key, err := loadKey(keyEnv, keyFile)
	if err != nil {
		return nil, err
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read encrypted secret file: %w", err)
	}
	var encrypted map[string]string
	if err := json.Unmarshal(data, &encrypted); err != nil {
		return nil, fmt.Errorf("decode encrypted secret file: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM cipher: %w", err)
	}

	values := make(map[string][]byte, len(encrypted))
	for name, encoded := range encrypted {
		payload, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("decode encrypted secret %q: %w", name, err)
		}
		if len(payload) < aead.NonceSize() {
			return nil, fmt.Errorf("encrypted secret %q is truncated", name)
		}
		nonce, ciphertext := payload[:aead.NonceSize()], payload[aead.NonceSize():]
		plaintext, err := aead.Open(nil, nonce, ciphertext, []byte(name))
		if err != nil {
			return nil, fmt.Errorf("decrypt secret %q: %w", name, err)
		}
		values[name] = plaintext
	}
	return &Provider{values: values}, nil
}

func (p *Provider) Get(_ context.Context, ref string) ([]byte, error) {
	value, ok := p.values[ref]
	if !ok {
		return nil, fmt.Errorf("encrypted secret %q not found", ref)
	}
	return append([]byte(nil), value...), nil
}

func loadKey(keyEnv, keyFile string) ([]byte, error) {
	if keyEnv != "" && keyFile != "" {
		return nil, errors.New("configure only one of key_env or key_file")
	}
	var key []byte
	var err error
	switch {
	case keyEnv != "":
		value, ok := os.LookupEnv(keyEnv)
		if !ok {
			return nil, fmt.Errorf("encryption key environment variable %q is not set", keyEnv)
		}
		key = []byte(value)
	case keyFile != "":
		key, err = os.ReadFile(keyFile)
		if err != nil {
			return nil, fmt.Errorf("read encryption key file: %w", err)
		}
		key = []byte(strings.TrimSpace(string(key)))
	default:
		return nil, errors.New("encryption key source is required")
	}

	if decoded, decodeErr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(key))); decodeErr == nil {
		key = decoded
	}
	if len(key) != 32 {
		sum := sha256.Sum256(key)
		key = sum[:]
	}
	return key, nil
}

// Seal encrypts plaintext secret values into the encrypted file format.
// Each value in plaintext is encrypted with AES-256-GCM using the secret name
// as associated data. The output file maps secret names to
// base64(nonce || ciphertext). The key is loaded from keyEnv or keyFile using
// the same rules as loadKey.
func Seal(plaintext map[string]string, keyEnv, keyFile string) ([]byte, error) {
	key, err := loadKey(keyEnv, keyFile)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM cipher: %w", err)
	}

	encrypted := make(map[string]string, len(plaintext))
	for name, value := range plaintext {
		nonce := make([]byte, aead.NonceSize())
		if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
			return nil, fmt.Errorf("generate nonce for secret %q: %w", name, err)
		}
		ciphertext := aead.Seal(nonce, nonce, []byte(value), []byte(name))
		encrypted[name] = base64.StdEncoding.EncodeToString(ciphertext)
	}

	encoded, err := json.MarshalIndent(encrypted, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode encrypted secrets: %w", err)
	}
	return encoded, nil
}
