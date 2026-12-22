package tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// writeTestCA creates a self-signed CA in a temp dir and returns the paths to
// its certificate and key in PEM form.
func writeTestCA(t *testing.T) (certPath, keyPath string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "lightrail test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal CA key: %v", err)
	}

	dir := t.TempDir()
	certPath = filepath.Join(dir, "ca.crt")
	keyPath = filepath.Join(dir, "ca.key")

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write CA certificate: %v", err)
	}

	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write CA key: %v", err)
	}

	return certPath, keyPath
}

func TestGetCertificateConcurrent(t *testing.T) {
	certPath, keyPath := writeTestCA(t)

	terminator, err := NewMITMTerminator(certPath, keyPath)
	if err != nil {
		t.Fatalf("NewMITMTerminator() error = %v", err)
	}

	hosts := []string{"api.example.com", "other.example.com", "third.example.com"}

	const goroutines = 32
	const iterations = 20

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		first    = make(map[string]*tls.Certificate, len(hosts))
		failures []string
	)

	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()

			for n := 0; n < iterations; n++ {
				host := hosts[(g+n)%len(hosts)]

				cert, err := terminator.GetCertificate(host)
				if err != nil {
					mu.Lock()
					failures = append(failures, fmt.Sprintf("GetCertificate(%q): %v", host, err))
					mu.Unlock()
					return
				}
				if cert == nil {
					mu.Lock()
					failures = append(failures, fmt.Sprintf("GetCertificate(%q) = nil", host))
					mu.Unlock()
					return
				}

				mu.Lock()
				if prev, ok := first[host]; ok && prev != cert {
					failures = append(failures, fmt.Sprintf("GetCertificate(%q) returned two different certificates", host))
				}
				first[host] = cert
				mu.Unlock()
			}
		}(g)
	}
	wg.Wait()

	if len(failures) > 0 {
		t.Fatalf("concurrent GetCertificate() failed: %v", failures[0])
	}
	if len(first) != len(hosts) {
		t.Fatalf("GetCertificate() covered %d hosts; want %d", len(first), len(hosts))
	}
}

func TestCertExpiringSoon(t *testing.T) {
	tests := []struct {
		name  string
		after time.Duration
		want  bool
	}{
		{"well within its lifetime", certRenewMargin + time.Hour, false},
		{"just outside the renewal margin", certRenewMargin + time.Second, false},
		{"just inside the renewal margin", certRenewMargin - time.Second, true},
		{"already expired", -time.Minute, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cert := &tls.Certificate{Leaf: &x509.Certificate{NotAfter: time.Now().Add(tc.after)}}
			if got := certExpiringSoon(cert); got != tc.want {
				t.Fatalf("certExpiringSoon() = %v; want %v", got, tc.want)
			}
		})
	}

	t.Run("nil certificate", func(t *testing.T) {
		if !certExpiringSoon(nil) {
			t.Fatal("certExpiringSoon(nil) = false; want true")
		}
	})

	t.Run("leaf not parsed", func(t *testing.T) {
		if !certExpiringSoon(&tls.Certificate{}) {
			t.Fatal("certExpiringSoon(&tls.Certificate{}) = false; want true")
		}
	})
}

// TestGetCertificateRenewsExpiredLeaf proves the sidecar does not keep serving
// a leaf after it expires: without renewal a process that runs longer than
// leafValidity would present an expired certificate to every client.
//
// x509 encodes NotAfter with one-second granularity, so the test seeds the
// cache with an already-expired certificate instead of waiting for a short
// lifetime to elapse.
func TestGetCertificateRenewsExpiredLeaf(t *testing.T) {
	certPath, keyPath := writeTestCA(t)

	terminator, err := NewMITMTerminator(certPath, keyPath)
	if err != nil {
		t.Fatalf("NewMITMTerminator() error = %v", err)
	}

	const host = "api.example.com"

	expired := &tls.Certificate{Leaf: &x509.Certificate{NotAfter: time.Now().Add(-time.Minute)}}
	terminator.certs.Store(host, expired)

	// Renewal happens concurrently on a busy sidecar, so hammer it: every
	// caller must come back with a live certificate, never the expired one.
	const goroutines = 16
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		renewed  = make(map[*tls.Certificate]struct{})
		failures []string
	)

	fail := func(msg string) {
		mu.Lock()
		failures = append(failures, msg)
		mu.Unlock()
	}

	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()

			cert, err := terminator.GetCertificate(host)
			switch {
			case err != nil:
				fail(fmt.Sprintf("GetCertificate(): %v", err))
				return
			case cert == expired:
				fail("GetCertificate() returned the expired certificate")
				return
			case cert.Leaf == nil:
				fail("GetCertificate() returned a certificate without a parsed leaf")
				return
			case cert.Leaf.NotAfter.Before(time.Now()):
				fail(fmt.Sprintf("GetCertificate() returned a certificate that expired at %v", cert.Leaf.NotAfter))
				return
			}

			mu.Lock()
			renewed[cert] = struct{}{}
			mu.Unlock()
		}()
	}
	wg.Wait()

	if len(failures) > 0 {
		t.Fatalf("concurrent GetCertificate() failed: %v", failures[0])
	}
	if len(renewed) == 0 {
		t.Fatal("GetCertificate() never renewed the certificate")
	}

	// The replacement must actually carry the configured lifetime.
	earliest := time.Now().Add(leafValidity - time.Hour)
	for cert := range renewed {
		if cert.Leaf.NotAfter.Before(earliest) {
			t.Fatalf("renewed certificate expires at %v; want at least %v", cert.Leaf.NotAfter, earliest)
		}
	}
}
