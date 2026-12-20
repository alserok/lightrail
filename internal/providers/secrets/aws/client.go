package aws

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
)

type AWSProvider struct {
	client   *secretsmanager.Client
	endpoint string
}

func NewAWSProvider(
	ctx context.Context,
	region string,
	endpoint string,
) (*AWSProvider, error) {
	opts := []func(*config.LoadOptions) error{
		config.WithRegion(region),
	}
	if endpoint != "" {
		opts = append(
			opts,
			config.WithEndpointResolverWithOptions(
				aws.EndpointResolverWithOptionsFunc(
					func(service, region string, options ...any) (aws.Endpoint, error) {
						if service == secretsmanager.ServiceID {
							return aws.Endpoint{
								URL:           endpoint,
								SigningRegion: region,
							}, nil
						}
						return aws.Endpoint{}, &aws.EndpointNotFoundError{}
					},
				),
			),
		)
	}

	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("load AWS config: %w", err)
	}

	return &AWSProvider{
		client:   secretsmanager.NewFromConfig(cfg),
		endpoint: endpoint,
	}, nil
}

func (p *AWSProvider) Get(
	ctx context.Context,
	ref string,
) ([]byte, error) {
	output, err := p.client.GetSecretValue(
		ctx,
		&secretsmanager.GetSecretValueInput{
			SecretId: aws.String(ref),
		},
	)
	if err != nil {
		return nil, fmt.Errorf("AWS GetSecretValue: %w", err)
	}

	if output.SecretString != nil {
		return []byte(*output.SecretString), nil
	}

	if output.SecretBinary != nil {
		return output.SecretBinary, nil
	}

	return nil, fmt.Errorf("AWS secret %q is empty", ref)
}
