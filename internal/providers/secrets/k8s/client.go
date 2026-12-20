package k8s

import (
	"context"
	"fmt"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// KubernetesProvider reads Kubernetes Secrets from a single configured
// namespace. Namespace enforcement prevents a binding from reading secrets in
// any namespace the service account can access.
type KubernetesProvider struct {
	client    kubernetes.Interface
	namespace string
}

// NewKubernetesProvider creates a provider scoped to namespace. It uses the
// in-cluster configuration, so it only works when running inside a pod.
func NewKubernetesProvider(namespace string) (*KubernetesProvider, error) {
	if strings.TrimSpace(namespace) == "" {
		return nil, fmt.Errorf("kubernetes namespace is required")
	}

	cfg, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("load in-cluster config: %w", err)
	}

	client, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("create Kubernetes client: %w", err)
	}

	return &KubernetesProvider{client: client, namespace: namespace}, nil
}

// Get resolves ref of the form "secret-name#key" and returns the value of key
// from the configured namespace. The namespace in the ref, if present, must
// match the configured namespace; otherwise the request is rejected.
func (p *KubernetesProvider) Get(
	ctx context.Context,
	ref string,
) ([]byte, error) {
	resource, key, found := strings.Cut(ref, "#")
	if !found || key == "" {
		return nil, fmt.Errorf("invalid Kubernetes secret reference: %q", ref)
	}

	// The ref may optionally include a namespace prefix ("ns/secret#key").
	// If present, it must match the configured namespace.
	namespace := p.namespace
	if idx := strings.Index(resource, "/"); idx >= 0 {
		refNamespace := resource[:idx]
		if refNamespace != p.namespace {
			return nil, fmt.Errorf(
				"Kubernetes secret %q is in namespace %q, but provider is scoped to %q",
				ref, refNamespace, p.namespace,
			)
		}
		resource = resource[idx+1:]
	}

	if resource == "" {
		return nil, fmt.Errorf("invalid Kubernetes secret reference: %q", ref)
	}

	secret, err := p.client.CoreV1().Secrets(namespace).Get(
		ctx,
		resource,
		metav1.GetOptions{},
	)
	if err != nil {
		return nil, fmt.Errorf("get Kubernetes secret: %w", err)
	}

	value, ok := secret.Data[key]
	if !ok {
		return nil, fmt.Errorf(
			"key %q not found in secret %s/%s",
			key, namespace, resource,
		)
	}

	return append([]byte(nil), value...), nil
}
