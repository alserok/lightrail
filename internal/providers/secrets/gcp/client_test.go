package gcp

import (
	"context"
	"strings"
	"testing"
)

func TestNewGCPProviderRejectsEmptyProject(t *testing.T) {
	ctx := context.Background()
	_, err := NewGCPProvider(ctx, "")
	if err == nil {
		t.Fatal("NewGCPProvider() expected error for empty project, got nil")
	}
}

func TestGetRejectsWrongProject(t *testing.T) {
	// Construct provider directly with nil client so we can test project
	// validation without GCP credentials.
	p := &GCPProvider{client: nil, project: "corp-prod"}

	// Ref targets a different project than configured.
	_, err := p.Get(context.Background(), "projects/other-prod/secrets/api-token/versions/latest")
	if err == nil {
		t.Fatal("Get() expected error for wrong project, got nil")
	}
	if !strings.Contains(err.Error(), "is not in project") {
		t.Fatalf("error = %v, want project mismatch", err)
	}
}

func TestGetPassesCorrectProject(t *testing.T) {
	// Construct provider directly with nil client so we can test project
	// validation without GCP credentials.
	p := &GCPProvider{client: nil, project: "corp-prod"}

	// Ref targets the configured project. Project validation passes; the
	// API call itself will fail on nil client, but that's after validation.
	_, err := p.Get(context.Background(), "projects/corp-prod/secrets/api-token/versions/latest")
	if err == nil {
		t.Fatal("Get() expected error (nil client), got nil")
	}
	if strings.Contains(err.Error(), "is not in project") {
		t.Fatalf("Get() unexpectedly rejected correct project: %v", err)
	}
}
