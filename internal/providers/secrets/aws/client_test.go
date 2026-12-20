package aws

import (
	"context"
	"testing"
)

func TestNewAWSProviderWithEndpoint(t *testing.T) {
	ctx := context.Background()
	p, err := NewAWSProvider(ctx, "us-east-1", "https://secretsmanager.localhost:4566")
	if err != nil {
		t.Fatalf("NewAWSProvider() error = %v", err)
	}
	if p == nil {
		t.Fatal("NewAWSProvider() returned nil provider")
	}
	if p.endpoint != "https://secretsmanager.localhost:4566" {
		t.Fatalf("endpoint = %q, want %q", p.endpoint, "https://secretsmanager.localhost:4566")
	}
}

func TestNewAWSProviderWithoutEndpoint(t *testing.T) {
	ctx := context.Background()
	p, err := NewAWSProvider(ctx, "us-east-1", "")
	if err != nil {
		t.Fatalf("NewAWSProvider() error = %v", err)
	}
	if p == nil {
		t.Fatal("NewAWSProvider() returned nil provider")
	}
	if p.endpoint != "" {
		t.Fatalf("endpoint = %q, want empty", p.endpoint)
	}
}

func TestGetRejectsEmptyRef(t *testing.T) {
	ctx := context.Background()
	p, err := NewAWSProvider(ctx, "us-east-1", "")
	if err != nil {
		t.Fatalf("NewAWSProvider() error = %v", err)
	}

	_, err = p.Get(ctx, "")
	if err == nil {
		t.Fatal("Get() expected error for empty ref, got nil")
	}
}
