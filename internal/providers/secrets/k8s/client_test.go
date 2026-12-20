package k8s

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
)

func newTestProvider(t *testing.T, namespace string, secrets ...*corev1.Secret) *KubernetesProvider {
	t.Helper()
	objects := make([]runtime.Object, 0, len(secrets))
	for _, s := range secrets {
		objects = append(objects, s)
	}
	client := fake.NewSimpleClientset(objects...)
	return &KubernetesProvider{client: client, namespace: namespace}
}

func TestGetReturnsSecretValue(t *testing.T) {
	ctx := context.Background()
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "api-token",
			Namespace: "agents",
		},
		Data: map[string][]byte{
			"token": []byte("super-secret-value"),
		},
	}

	p := newTestProvider(t, "agents", secret)
	value, err := p.Get(ctx, "api-token#token")
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if string(value) != "super-secret-value" {
		t.Fatalf("value = %q, want %q", value, "super-secret-value")
	}
}

func TestGetRejectsNamespaceMismatch(t *testing.T) {
	ctx := context.Background()
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "api-token",
			Namespace: "agents",
		},
		Data: map[string][]byte{
			"token": []byte("super-secret-value"),
		},
	}

	p := newTestProvider(t, "agents", secret)

	// Ref explicitly names a different namespace.
	_, err := p.Get(ctx, "other-ns/api-token#token")
	if err == nil {
		t.Fatal("Get() expected error for namespace mismatch, got nil")
	}
}

func TestGetRejectsInvalidRef(t *testing.T) {
	ctx := context.Background()
	p := newTestProvider(t, "agents")

	for _, ref := range []string{
		"",
		"no-hash",
		"secret#",
		"#key",
	} {
		_, err := p.Get(ctx, ref)
		if err == nil {
			t.Fatalf("Get() for ref %q expected error, got nil", ref)
		}
	}
}

func TestGetReturnsErrorForMissingKey(t *testing.T) {
	ctx := context.Background()
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "api-token",
			Namespace: "agents",
		},
		Data: map[string][]byte{
			"other": []byte("value"),
		},
	}

	p := newTestProvider(t, "agents", secret)
	_, err := p.Get(ctx, "api-token#token")
	if err == nil {
		t.Fatal("Get() expected error for missing key, got nil")
	}
}

func TestGetReturnsErrorForMissingSecret(t *testing.T) {
	ctx := context.Background()
	p := newTestProvider(t, "agents")
	_, err := p.Get(ctx, "nonexistent#token")
	if err == nil {
		t.Fatal("Get() expected error for missing secret, got nil")
	}
}
