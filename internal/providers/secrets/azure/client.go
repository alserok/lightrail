package azure

import (
	"context"
	"fmt"
	"net/url"

	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
)

type AzureProvider struct {
	client *azsecrets.Client
}

func NewAzureProvider(vaultURL string) (*AzureProvider, error) {
	credential, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {
		return nil, fmt.Errorf("create Azure credential: %w", err)
	}

	client, err := azsecrets.NewClient(
		vaultURL,
		credential,
		nil,
	)
	if err != nil {
		return nil, fmt.Errorf("create Key Vault client: %w", err)
	}

	return &AzureProvider{client: client}, nil
}

func (p *AzureProvider) Get(
	ctx context.Context,
	ref string,
) ([]byte, error) {
	name, err := url.PathUnescape(ref)
	if err != nil {
		return nil, fmt.Errorf("decode Azure secret name: %w", err)
	}
	result, err := p.client.GetSecret(
		ctx,
		name,
		"",
		nil,
	)
	if err != nil {
		return nil, fmt.Errorf("Azure GetSecret: %w", err)
	}

	if result.Value == nil {
		return nil, fmt.Errorf("Azure secret %q is empty", ref)
	}

	return []byte(*result.Value), nil
}
