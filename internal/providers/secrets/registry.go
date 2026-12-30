package secrets

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/alserok/lightrail/internal/config"
	"github.com/alserok/lightrail/internal/providers/secrets/aws"
	"github.com/alserok/lightrail/internal/providers/secrets/azure"
	fileprovider "github.com/alserok/lightrail/internal/providers/secrets/file"
	"github.com/alserok/lightrail/internal/providers/secrets/gcp"
	"github.com/alserok/lightrail/internal/providers/secrets/hashicorp"
	"github.com/alserok/lightrail/internal/providers/secrets/k8s"
)

// Registry creates configured provider clients and a resolver. Providers are
// closed by Close after the interceptor stops.
type Registry struct {
	backends []Provider
	resolver *Resolver
}

type candidate struct {
	configured bool
	scheme     string
}

func NewRegistry(ctx context.Context, configs []config.SecretsProvider) (*Registry, error) {
	backends := make(map[string]Provider)
	owned := make([]Provider, 0, len(configs))

	var bindings []config.SecretBinding

	cleanup := func() {
		for i := len(owned) - 1; i >= 0; i-- {
			backend := owned[i]
			if closer, ok := backend.(Closer); ok {
				_ = closer.Close()
			}
		}
	}

	for i, entry := range configs {
		var (
			count  int
			scheme string

			p          = entry.Provider
			candidates = []candidate{
				{p.AWS != nil, "aws-sm"},
				{p.GCP != nil, "gcp-sm"},
				{p.Azure != nil, "azure-kv"},
				{p.Kubernetes != nil, "k8s"},
				{p.Vault != nil, "vault"},
				{p.File != nil, "file"},
			}
		)

		for _, cand := range candidates {
			if cand.configured {
				count++
				scheme = cand.scheme
			}
		}

		if count > 1 {
			cleanup()
			return nil, fmt.Errorf("secrets_provider[%d] must configure exactly one provider", i)
		}

		// Only initialize a backend when a binding actually references it, so
		// unused provider entries cannot fail startup on missing credentials.
		needed := false
		for _, binding := range entry.Bindings {
			refScheme, _, err := parseReference(binding.Ref)
			if err != nil {
				cleanup()
				return nil, fmt.Errorf("secrets_provider[%d] binding %q: %w", i, binding.Name, err)
			}
			if count == 0 && refScheme != "env" {
				cleanup()
				return nil, fmt.Errorf("secrets_provider[%d] needs a configured provider for reference %q", i, binding.Name)
			}
			if refScheme == scheme {
				needed = true
			}
		}

		bindings = append(bindings, entry.Bindings...)
		if count == 0 || !needed {
			continue
		}

		var backend Provider
		var err error
		switch scheme {
		case "aws-sm":
			backend, err = aws.NewAWSProvider(ctx, p.AWS.Region, p.AWS.Endpoint)
		case "gcp-sm":
			backend, err = gcp.NewGCPProvider(ctx, p.GCP.Project)
		case "azure-kv":
			backend, err = azure.NewAzureProvider(p.Azure.VaultURL)
		case "k8s":
			backend, err = k8s.NewKubernetesProvider(p.Kubernetes.Namespace)
		case "vault":
			backend, err = hashicorp.NewVaultProvider(p.Vault.Address, p.Vault.Namespace, p.Vault.Auth)
		case "file":
			backend, err = fileprovider.NewProvider(p.File.Path, p.File.KeyEnv, p.File.KeyFile)
		}
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("initialize secrets_provider[%d] (%s): %w", i, scheme, err)
		}

		if prior := backends[scheme]; prior != nil {
			cleanup()
			if closer, ok := backend.(Closer); ok {
				_ = closer.Close()
			}
			return nil, fmt.Errorf("multiple %s providers are configured; use one provider entry per scheme", scheme)
		}

		backends[scheme] = backend
		owned = append(owned, backend)
	}

	// env references are resolved locally and don't require a backend entry.
	backends["env"] = envProvider{}

	resolver, err := NewResolver(bindings, backends)
	if err != nil {
		cleanup()
		return nil, err
	}

	return &Registry{backends: owned, resolver: resolver}, nil
}

type envProvider struct{}

func (envProvider) Get(_ context.Context, ref string) ([]byte, error) {
	value, ok := os.LookupEnv(ref)
	if !ok {
		return nil, errors.New("environment secret is not set")
	}
	return []byte(value), nil
}

func (r *Registry) Resolver() *Resolver {
	if r == nil {
		return nil
	}
	return r.resolver
}

func (r *Registry) Close() error {
	if r == nil {
		return nil
	}
	var errs []error
	if r.resolver != nil {
		if err := r.resolver.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	for i := len(r.backends) - 1; i >= 0; i-- {
		backend := r.backends[i]
		if closer, ok := backend.(Closer); ok {
			if err := closer.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}
