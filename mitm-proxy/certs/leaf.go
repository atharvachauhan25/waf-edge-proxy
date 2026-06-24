package certs

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"sync"
	"time"
)

// LeafGenerator mints a tls.Certificate for any hostname on demand,
// signed by the loaded root CA, and caches results in memory so we
// don't regenerate a cert on every single request to the same host.
type LeafGenerator struct {
	caCert *x509.Certificate
	caKey  *rsa.PrivateKey

	mu    sync.RWMutex
	cache map[string]*tls.Certificate
}

func NewLeafGenerator(caCertPath, caKeyPath string) (*LeafGenerator, error) {
	caCert, caKey, err := LoadCA(caCertPath, caKeyPath)
	if err != nil {
		return nil, fmt.Errorf("loading CA for leaf generator: %w", err)
	}
	return &LeafGenerator{
		caCert: caCert,
		caKey:  caKey,
		cache:  make(map[string]*tls.Certificate),
	}, nil
}

// GetCertificate returns a *tls.Certificate for host, generating and
// caching a new one signed by our CA if we haven't seen this host yet.
// This is the function goproxy's MITM hook will call per-CONNECT.
func (g *LeafGenerator) GetCertificate(host string) (*tls.Certificate, error) {
	g.mu.RLock()
	if cert, ok := g.cache[host]; ok {
		g.mu.RUnlock()
		return cert, nil
	}
	g.mu.RUnlock()

	cert, err := g.signLeaf(host)
	if err != nil {
		return nil, err
	}

	g.mu.Lock()
	g.cache[host] = cert
	g.mu.Unlock()

	return cert, nil
}

func (g *LeafGenerator) signLeaf(host string) (*tls.Certificate, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generating leaf key for %s: %w", host, err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generating serial for %s: %w", host, err)
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   host,
			Organization: []string{"BISAG-N PS-1 Forward Proxy (lab use only)"},
		},
		NotBefore:   time.Now().Add(-time.Hour),
		NotAfter:    time.Now().AddDate(0, 0, 7), // short-lived leaf, 7 days
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	// SNI/CONNECT hosts can be IPs or DNS names - set whichever applies.
	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{host}
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, template, g.caCert, &priv.PublicKey, g.caKey)
	if err != nil {
		return nil, fmt.Errorf("signing leaf cert for %s: %w", host, err)
	}

	return &tls.Certificate{
		Certificate: [][]byte{derBytes, g.caCert.Raw},
		PrivateKey:  priv,
	}, nil
}
