// Package tls provides TLS interception (MITM) support for configured hosts.
// It generates leaf certificates on the fly, signed by a configured CA, so
// Lightrail can terminate TLS from the client, inspect/modify the HTTP request,
// and re-encrypt to the upstream.
package tls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"sync"
	"time"
)

// MITMTerminator terminates TLS connections from clients by presenting a
// leaf certificate for the requested hostname, signed by a configured CA.
// Generated certificates are cached by hostname and replaced once they near
// expiry, so long-running processes keep serving valid certificates.
type MITMTerminator struct {
	caCert *x509.Certificate
	caKey  crypto.Signer

	// certs caches generated leaf certificates by hostname. A sync.Map is
	// used because GetCertificate runs concurrently on every MITM handshake.
	certs sync.Map // string -> *tls.Certificate
}

// NewMITMTerminator loads a CA certificate and private key from PEM files and
// returns a terminator that can sign leaf certificates for any hostname.
func NewMITMTerminator(caCertPath, caKeyPath string) (*MITMTerminator, error) {
	caCertPEM, err := os.ReadFile(caCertPath)
	if err != nil {
		return nil, fmt.Errorf("read CA certificate: %w", err)
	}
	caKeyPEM, err := os.ReadFile(caKeyPath)
	if err != nil {
		return nil, fmt.Errorf("read CA key: %w", err)
	}

	caCertBlock, _ := pem.Decode(caCertPEM)
	if caCertBlock == nil || caCertBlock.Type != "CERTIFICATE" {
		return nil, errors.New("CA certificate PEM does not contain a CERTIFICATE block")
	}
	caCert, err := x509.ParseCertificate(caCertBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate: %w", err)
	}

	caKeyBlock, _ := pem.Decode(caKeyPEM)
	if caKeyBlock == nil {
		return nil, errors.New("CA key PEM does not contain a key block")
	}
	caKey, err := parsePrivateKey(caKeyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA private key: %w", err)
	}

	if !caCert.IsCA {
		return nil, errors.New("configured CA certificate is not marked as a CA")
	}

	return &MITMTerminator{
		caCert: caCert,
		caKey:  caKey,
	}, nil
}

// Leaf certificates are minted with a fixed lifetime and cached until they
// near expiry, so a sidecar that runs for days keeps serving a valid
// certificate instead of one that expired the day after it was first used.
const (
	// leafValidity is how long a generated leaf certificate is valid.
	leafValidity = 24 * time.Hour
	// certRenewMargin is how long before a leaf's NotAfter that we start
	// minting a replacement, so a handshake never races the expiry.
	certRenewMargin = time.Hour
)

// certExpiringSoon reports whether cert must be replaced because it is nil,
// has no parsed leaf, or has expired / is within certRenewMargin of expiring.
func certExpiringSoon(cert *tls.Certificate) bool {
	if cert == nil || cert.Leaf == nil {
		return true
	}
	return !time.Now().Before(cert.Leaf.NotAfter.Add(-certRenewMargin))
}

// GetCertificate returns a leaf certificate for host, generating and caching
// it on first use and replacing it once it nears expiry. It implements
// tls.Config.GetCertificate.
func (m *MITMTerminator) GetCertificate(host string) (*tls.Certificate, error) {
	for {
		v, loaded := m.certs.Load(host)
		if loaded {
			cert := v.(*tls.Certificate)
			if !certExpiringSoon(cert) {
				return cert, nil
			}
		}

		cert, err := m.generateCertificate(host)
		if err != nil {
			return nil, err
		}

		if !loaded {
			// First use for this host: publish the certificate, or adopt the
			// one a concurrent handshake published first, so every handshake
			// presents the same certificate.
			if actual, dup := m.certs.LoadOrStore(host, cert); dup {
				return actual.(*tls.Certificate), nil
			}
			return cert, nil
		}

		// The cached certificate needs renewal: swap it only if it is still
		// the one we inspected, so concurrent renewals converge on a single
		// certificate instead of each keeping their own.
		if m.certs.CompareAndSwap(host, v, cert) {
			return cert, nil
		}

		// Another handshake renewed it first; loop and take theirs.
	}
}

// generateCertificate creates a leaf certificate for host signed by the CA.
func (m *MITMTerminator) generateCertificate(host string) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(leafValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	// RFC 5280: an IP address belongs in iPAddress SANs, not dNSName. Clients
	// verifying a connection to an IP literal reject a DNS SAN containing it.
	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{host}
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, template, m.caCert, &key.PublicKey, m.caKey)
	if err != nil {
		return nil, fmt.Errorf("sign leaf certificate: %w", err)
	}

	// Keep the parsed leaf so expiry can be checked on later lookups without
	// re-parsing the PEM.
	leaf, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return nil, fmt.Errorf("parse leaf certificate: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal leaf key: %w", err)
	}
	keyPEMBlock := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyPEM})

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEMBlock)
	if err != nil {
		return nil, fmt.Errorf("build leaf key pair: %w", err)
	}
	tlsCert.Leaf = leaf
	return &tlsCert, nil
}

// parsePrivateKey attempts to parse a private key in PKCS#8 or PKCS#1 form.
func parsePrivateKey(data []byte) (crypto.Signer, error) {
	key, err := x509.ParsePKCS8PrivateKey(data)
	if err != nil {
		key, err = x509.ParsePKCS1PrivateKey(data)
		if err != nil {
			return nil, fmt.Errorf("parse private key (tried PKCS#8 and PKCS#1): %w", err)
		}
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("private key is not a signer")
	}
	return signer, nil
}

// PeekedConn wraps a net.Conn and returns a prefix of already-read bytes
// before reading from the underlying connection. This is used when the TLS
// ClientHello has been peeked by a bufio.Reader but the underlying connection
// still needs to deliver those bytes to the TLS handshake.
type PeekedConn struct {
	net.Conn
	peeked []byte
}

// NewPeekedConn wraps conn and prefixes reads with the already-peeked bytes.
func NewPeekedConn(conn net.Conn, peeked []byte) *PeekedConn {
	return &PeekedConn{Conn: conn, peeked: peeked}
}

func (c *PeekedConn) Read(b []byte) (int, error) {
	if len(c.peeked) > 0 {
		n := copy(b, c.peeked)
		c.peeked = c.peeked[n:]
		return n, nil
	}
	return c.Conn.Read(b)
}
