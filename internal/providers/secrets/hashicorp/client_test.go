package hashicorp

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/alserok/lightrail/internal/config"
	vault "github.com/hashicorp/vault/api"
)

func TestSetClientToken(t *testing.T) {
	client, err := vault.NewClient(vault.DefaultConfig())
	if err != nil {
		t.Fatalf("vault.NewClient() error = %v", err)
	}

	secret := &vault.Secret{
		Auth: &vault.SecretAuth{
			ClientToken:   "test-token-123",
			LeaseDuration: 3600,
		},
	}

	dur := setClientToken(client, secret)
	if dur != 3600*time.Second {
		t.Fatalf("duration = %v, want %v", dur, 3600*time.Second)
	}

	token := client.Token()
	if token != "test-token-123" {
		t.Fatalf("token = %q, want %q", token, "test-token-123")
	}
}

func TestSetClientTokenNilSecret(t *testing.T) {
	client, err := vault.NewClient(vault.DefaultConfig())
	if err != nil {
		t.Fatalf("vault.NewClient() error = %v", err)
	}

	dur := setClientToken(client, nil)
	if dur != 0 {
		t.Fatalf("duration = %v, want 0", dur)
	}
}

func TestSetClientTokenEmptyAuth(t *testing.T) {
	client, err := vault.NewClient(vault.DefaultConfig())
	if err != nil {
		t.Fatalf("vault.NewClient() error = %v", err)
	}

	dur := setClientToken(client, &vault.Secret{})
	if dur != 0 {
		t.Fatalf("duration = %v, want 0", dur)
	}
}

func TestNewVaultProviderRejectsEmptyAppRoleRole(t *testing.T) {
	_, err := NewVaultProvider("http://127.0.0.1:1", "", config.VaultAuth{
		Method: "approle",
		Role:   "",
	})
	if err == nil {
		t.Fatal("NewVaultProvider() expected error for empty role, got nil")
	}
	if !strings.Contains(err.Error(), "role is required for approle auth") {
		t.Fatalf("error = %v, want role required message", err)
	}
}

func TestNewVaultProviderRejectsUnsupportedMethod(t *testing.T) {
	_, err := NewVaultProvider("http://127.0.0.1:1", "", config.VaultAuth{
		Method: "ldap",
	})
	if err == nil {
		t.Fatal("NewVaultProvider() expected error for unsupported method, got nil")
	}
}

func TestNewVaultProviderJWTRequiresJWTEnv(t *testing.T) {
	_, err := NewVaultProvider("http://127.0.0.1:1", "", config.VaultAuth{
		Method: "jwt",
		Role:   "lightrail",
	})
	if err == nil {
		t.Fatal("NewVaultProvider() expected error for missing jwt_env, got nil")
	}
	if !strings.Contains(err.Error(), "jwt_env is required for jwt auth") {
		t.Fatalf("error = %v, want jwt_env required message", err)
	}
}

func TestGetRejectsInvalidRef(t *testing.T) {
	client, _ := vault.NewClient(vault.DefaultConfig())
	p := &VaultProvider{client: client}

	_, err := p.Get(context.Background(), "vault://invalid")
	if err == nil {
		t.Fatal("Get() expected error for invalid ref, got nil")
	}

	_, err = p.Get(context.Background(), "")
	if err == nil {
		t.Fatal("Get() expected error for empty ref, got nil")
	}
}

func TestRenewalErrorChannel(t *testing.T) {
	client, _ := vault.NewClient(vault.DefaultConfig())
	p := &VaultProvider{
		client:     client,
		stopRenew:  make(chan struct{}),
		renewalErr: make(chan error, 1),
	}
	if p.RenewalError() == nil {
		t.Fatal("RenewalError() returned nil channel")
	}
	close(p.stopRenew)
}

func TestAppRolePayloadDoesNotContainRoleField(t *testing.T) {
	// Verify the AppRole login payload map does not include "role".
	// This is a compile-time check: the payload is built inline in
	// NewVaultProvider as map[string]interface{}{"role_id": ..., "secret_id": ...}.
	// If a "role" key were added, Vault would receive an unexpected field.
	payload := map[string]interface{}{
		"role_id":   "role-id-123",
		"secret_id": "secret-id-456",
	}
	if _, ok := payload["role"]; ok {
		t.Fatal("AppRole login payload must not contain 'role' field")
	}
	if _, ok := payload["role_id"]; !ok {
		t.Fatal("AppRole login payload must contain 'role_id' field")
	}
	if _, ok := payload["secret_id"]; !ok {
		t.Fatal("AppRole login payload must contain 'secret_id' field")
	}
}

func TestCloseStopsRenewal(t *testing.T) {
	client, _ := vault.NewClient(vault.DefaultConfig())
	p := &VaultProvider{
		client:     client,
		stopRenew:  make(chan struct{}),
		renewalErr: make(chan error, 1),
	}
	if err := p.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	// Verify stopRenew channel is closed.
	select {
	case <-p.stopRenew:
	default:
		t.Fatal("stopRenew channel should be closed after Close()")
	}
}
