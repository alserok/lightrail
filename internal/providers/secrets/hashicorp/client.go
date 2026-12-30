package hashicorp

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/alserok/lightrail/internal/config"
	"github.com/alserok/lightrail/internal/providers/secrets/lease"
	vault "github.com/hashicorp/vault/api"
)

type VaultProvider struct {
	client     *vault.Client
	leaseDur   time.Duration
	stopRenew  chan struct{}
	renewalErr chan error
}

// NewVaultProvider creates a Vault provider and authenticates using the
// configured method. For Kubernetes, JWT, and AppRole auth, the returned
// token is renewed periodically in the background so it does not expire.
func NewVaultProvider(address, namespace string, authConfig config.VaultAuth) (*VaultProvider, error) {
	cfg := vault.DefaultConfig()
	cfg.Address = address

	client, err := vault.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("create Vault client: %w", err)
	}
	if namespace != "" {
		client.SetNamespace(namespace)
	}

	var leaseDur time.Duration

	switch strings.ToLower(authConfig.Method) {
	case "", "token":
		token := os.Getenv(authConfig.TokenEnv)
		if authConfig.TokenEnv == "" {
			token = os.Getenv("VAULT_TOKEN")
		}
		if token == "" && authConfig.TokenFile != "" {
			data, err := os.ReadFile(authConfig.TokenFile)
			if err != nil {
				return nil, fmt.Errorf("read Vault token file: %w", err)
			}
			token = strings.TrimSpace(string(data))
		}
		if token == "" && authConfig.TokenEnv != "" {
			return nil, fmt.Errorf("Vault token environment variable %q is empty", authConfig.TokenEnv)
		}
		if token != "" {
			client.SetToken(token)
		}
	case "kubernetes":
		jwt, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/token")
		if err != nil {
			return nil, fmt.Errorf("read Kubernetes service-account token: %w", err)
		}
		mount := authConfig.Mount
		if mount == "" {
			mount = "kubernetes"
		}
		secret, err := client.Logical().Write(
			mount+"/login",
			map[string]interface{}{"role": authConfig.Role, "jwt": strings.TrimSpace(string(jwt))},
		)
		if err != nil {
			return nil, fmt.Errorf("authenticate to Vault with Kubernetes: %w", err)
		}
		leaseDur = setClientToken(client, secret)
	case "jwt":
		if authConfig.JWTEnv == "" {
			return nil, fmt.Errorf("Vault jwt_env is required for jwt auth")
		}
		jwt := os.Getenv(authConfig.JWTEnv)
		if jwt == "" {
			return nil, fmt.Errorf("Vault JWT environment variable %q is empty", authConfig.JWTEnv)
		}
		mount := authConfig.Mount
		if mount == "" {
			mount = "jwt"
		}
		secret, err := client.Logical().Write(
			mount+"/login",
			map[string]interface{}{"role": authConfig.Role, "jwt": jwt},
		)
		if err != nil {
			return nil, fmt.Errorf("authenticate to Vault with JWT: %w", err)
		}
		leaseDur = setClientToken(client, secret)
	case "approle":
		if authConfig.Role == "" {
			return nil, fmt.Errorf("Vault role is required for approle auth")
		}
		roleID := os.Getenv("VAULT_ROLE_ID")
		secretID := os.Getenv("VAULT_SECRET_ID")
		if roleID == "" || secretID == "" {
			return nil, fmt.Errorf("VAULT_ROLE_ID and VAULT_SECRET_ID are required for approle auth")
		}
		mount := authConfig.Mount
		if mount == "" {
			mount = "approle"
		}
		// AppRole login takes role_id and secret_id only. Sending "role" is
		// not part of the AppRole login contract and can cause unexpected
		// behavior on some Vault versions.
		secret, err := client.Logical().Write(
			mount+"/login",
			map[string]interface{}{"role_id": roleID, "secret_id": secretID},
		)
		if err != nil {
			return nil, fmt.Errorf("authenticate to Vault with AppRole: %w", err)
		}
		leaseDur = setClientToken(client, secret)
	default:
		return nil, fmt.Errorf("unsupported Vault auth method %q", authConfig.Method)
	}

	p := &VaultProvider{
		client:     client,
		leaseDur:   leaseDur,
		stopRenew:  make(chan struct{}),
		renewalErr: make(chan error, 1),
	}

	// Only token auth and no explicit TTL means a static token — no renewal
	// needed. For all other methods, renew the token before it expires.
	if authConfig.Method == "" || authConfig.Method == "token" {
		return p, nil
	}

	if leaseDur <= 0 {
		// No lease duration returned; nothing to renew.
		return p, nil
	}

	go p.renewToken(leaseDur)
	return p, nil
}

// setClientToken applies the token from a Vault auth response and returns the
// lease duration so the caller can schedule renewal.
func setClientToken(client *vault.Client, secret *vault.Secret) time.Duration {
	if secret == nil || secret.Auth == nil || secret.Auth.ClientToken == "" {
		return 0
	}
	client.SetToken(secret.Auth.ClientToken)
	if secret.Auth.LeaseDuration > 0 {
		return time.Duration(secret.Auth.LeaseDuration) * time.Second
	}
	return 0
}

// renewToken renews the Vault token periodically in the background. It renews
// at half the lease duration to ensure the token never expires in practice.
func (p *VaultProvider) renewToken(leaseDur time.Duration) {
	interval := leaseDur / 2
	if interval <= 0 {
		interval = time.Minute
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-p.stopRenew:
			return
		case <-ticker.C:
			secret, err := p.client.Auth().Token().RenewSelf(int(leaseDur.Seconds()))
			if err != nil {
				select {
				case p.renewalErr <- fmt.Errorf("renew Vault token: %w", err):
				default:
				}
				continue
			}
			if secret != nil && secret.Auth != nil && secret.Auth.ClientToken != "" {
				p.client.SetToken(secret.Auth.ClientToken)
			}
		}
	}
}

// RenewalError returns a channel that receives errors from background token
// renewal. Consumers can read it to detect when renewal is failing.
func (p *VaultProvider) RenewalError() <-chan error {
	return p.renewalErr
}

// Close stops background token renewal.
func (p *VaultProvider) Close() error {
	close(p.stopRenew)
	return nil
}

func (p *VaultProvider) Get(
	ctx context.Context,
	ref string,
) ([]byte, error) {
	secret, err := p.GetWithLease(ctx, ref)
	if err != nil {
		return nil, err
	}
	return secret.Value, nil
}

// GetWithLease reads a Vault secret and returns lease metadata when the path is
// a dynamic secret engine. KV v2 secrets have no lease and report zero lease
// fields; callers then use the binding's TTL for rotation.
func (p *VaultProvider) GetWithLease(
	ctx context.Context,
	ref string,
) (lease.Secret, error) {
	path, key, found := strings.Cut(ref, "#")
	if !found || path == "" || key == "" {
		return lease.Secret{}, fmt.Errorf("Vault reference must be path#key")
	}
	secret, err := p.client.Logical().ReadWithContext(ctx, path)
	if err != nil {
		return lease.Secret{}, fmt.Errorf("Vault read: %w", err)
	}

	if secret == nil {
		return lease.Secret{}, fmt.Errorf("Vault secret %q not found", ref)
	}

	var data map[string]interface{}
	if nested, ok := secret.Data["data"].(map[string]interface{}); ok {
		data = nested
	} else {
		// Dynamic engines return fields at the top level rather than under a
		// KV v2 "data" envelope.
		data = secret.Data
	}
	value, ok := data[key].(string)
	if !ok {
		return lease.Secret{}, fmt.Errorf("Vault secret has no string field %q", key)
	}

	return lease.Secret{
		Value:         []byte(value),
		LeaseID:       secret.LeaseID,
		LeaseDuration: time.Duration(secret.LeaseDuration) * time.Second,
		Renewable:     secret.Renewable,
	}, nil
}

// RenewLease renews a dynamic secret lease.
func (p *VaultProvider) RenewLease(ctx context.Context, leaseID string, increment time.Duration) (time.Duration, error) {
	if leaseID == "" {
		return 0, fmt.Errorf("Vault lease ID is empty")
	}
	seconds := int(increment.Seconds())
	if seconds < 1 {
		seconds = 1
	}
	secret, err := p.client.Sys().RenewWithContext(ctx, leaseID, seconds)
	if err != nil {
		return 0, fmt.Errorf("renew Vault lease: %w", err)
	}
	if secret == nil {
		return 0, fmt.Errorf("renew Vault lease: empty response")
	}
	return time.Duration(secret.LeaseDuration) * time.Second, nil
}
