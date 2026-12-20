package gcp

import (
	"context"
	"fmt"
	"strings"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	secretmanagerpb "cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
)

type GCPProvider struct {
	client  *secretmanager.Client
	project string
}

func NewGCPProvider(ctx context.Context, project string) (*GCPProvider, error) {
	if strings.TrimSpace(project) == "" {
		return nil, fmt.Errorf("GCP project is required")
	}

	client, err := secretmanager.NewClient(ctx)
	if err != nil {
		return nil, fmt.Errorf(
			"create GCP Secret Manager client: %w",
			err,
		)
	}

	return &GCPProvider{
		client:  client,
		project: project,
	}, nil
}

func (p *GCPProvider) Get(
	ctx context.Context,
	ref string,
) ([]byte, error) {
	// Validate that the ref targets the configured project before calling
	// the API. This runs even when the client is nil, so tests can verify
	// project validation without credentials.
	prefix := fmt.Sprintf("projects/%s/", p.project)
	if !strings.HasPrefix(ref, prefix) {
		return nil, fmt.Errorf(
			"GCP secret %q is not in project %q",
			ref, p.project,
		)
	}

	if p.client == nil {
		return nil, fmt.Errorf("GCP client is not initialized")
	}

	result, err := p.client.AccessSecretVersion(
		ctx,
		&secretmanagerpb.AccessSecretVersionRequest{
			Name: ref,
		},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"access GCP secret version %q: %w",
			ref,
			err,
		)
	}

	if result.Payload == nil {
		return nil, fmt.Errorf(
			"GCP secret %q has no payload",
			ref,
		)
	}

	return append([]byte(nil), result.Payload.Data...), nil
}

func (p *GCPProvider) Close() error {
	if p.client == nil {
		return nil
	}
	return p.client.Close()
}
