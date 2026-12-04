package ezserver

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"

	"github.com/caddyserver/certmagic"
	"golang.org/x/net/idna"
)

// ACMEManager obtains and renews P-384 TLS certificates on demand.
// Instances are created by TLSConfig.ToConfig. Call Stop when done using one.
type ACMEManager struct {
	config *certmagic.Config
	issuer *certmagic.ACMEIssuer
	cache  *certmagic.Cache
	hosts  map[string]bool
	stop   sync.Once
}

func newACMEManager(c *TLSConfig) (*ACMEManager, error) {
	m := &ACMEManager{hosts: make(map[string]bool)}
	for _, host := range c.ACMEHosts {
		name, err := acmeHost(host)
		if err != nil {
			return nil, err
		}
		m.hosts[name] = true
	}

	var storage certmagic.Storage = newMemoryStorage()
	if c.ACMECacheDir != "" {
		// Never use the legacy cache root for CertMagic assets or cleanup.
		storage = &certmagic.FileStorage{Path: filepath.Join(c.ACMECacheDir, "ezserver-certmagic")}
	}
	m.cache = certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) {
			return m.config, nil
		},
	})
	m.config = certmagic.New(m.cache, certmagic.Config{
		Storage:   storage,
		KeySource: certmagic.StandardKeyGenerator{KeyType: certmagic.P384},
		OnDemand: &certmagic.OnDemandConfig{
			DecisionFunc: func(_ context.Context, name string) error {
				return m.checkHost(name)
			},
		},
	})
	ca := c.ACMEDirectoryURL
	if ca == "" {
		ca = certmagic.LetsEncryptProductionCA
	}
	m.issuer = certmagic.NewACMEIssuer(m.config, certmagic.ACMEIssuer{
		CA:     ca,
		Agreed: true,
	})
	// Use only the configured CA, including for retries.
	m.issuer.TestCA = ""
	m.config.Issuers = []certmagic.Issuer{m.issuer}
	return m, nil
}

// GetCertificate implements tls.Config.GetCertificate.
func (m *ACMEManager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if err := m.checkHost(hello.ServerName); err != nil {
		return nil, err
	}
	return m.config.GetCertificate(hello)
}

// HTTPHandler wraps fallback with the ACME HTTP-01 challenge handler.
// A nil fallback returns 404 for requests that are not active challenges.
func (m *ACMEManager) HTTPHandler(fallback http.Handler) http.Handler {
	if fallback == nil {
		fallback = http.NotFoundHandler()
	}
	return m.issuer.HTTPChallengeHandler(fallback)
}

// Stop stops background certificate maintenance. It is safe to call repeatedly.
func (m *ACMEManager) Stop() {
	m.stop.Do(m.cache.Stop)
}

func (m *ACMEManager) checkHost(host string) error {
	name, err := acmeHost(host)
	if err != nil {
		return err
	}
	if !m.hosts[name] {
		return fmt.Errorf("ACME host %q is not allowed", host)
	}
	return nil
}

func acmeHost(host string) (string, error) {
	return idna.Lookup.ToASCII(strings.ToLower(strings.TrimSuffix(host, ".")))
}
