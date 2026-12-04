package ezserver

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"
)

func TestP384IssuanceRenewalAndLegacyCache(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	legacy := map[string][]byte{
		"example.com":      []byte("legacy certificate and key"),
		"example.com+rsa":  []byte("legacy RSA certificate"),
		"acme_account+key": []byte("legacy account key"),
	}
	for name, contents := range legacy {
		if err := os.WriteFile(filepath.Join(dir, name), contents, 0600); err != nil {
			t.Fatal(err)
		}
	}
	c := &TLSConfig{Default: testKeyCert(t, "default.example"), ACMEHosts: []string{"example.com"}, ACMECacheDir: dir}
	tlsConfig, manager, err := c.ToConfig()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Stop)
	issuer := newTestIssuer(t)
	manager.config.Issuers = []certmagic.Issuer{issuer}

	// Exercise on-demand issuance through a real TLS handshake.
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	server.TLS = tlsConfig
	server.StartTLS()
	defer server.Close()
	conn, err := tls.Dial("tcp", server.Listener.Addr().String(), &tls.Config{
		ServerName: "example.com", InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	assertP384(t, conn.ConnectionState().PeerCertificates[0].PublicKey)
	conn.Close()
	if issuer.issued != 1 {
		t.Fatalf("issued %d certificates, want 1", issuer.issued)
	}
	if err := manager.config.RenewCertSync(ctx, "example.com", true); err != nil {
		t.Fatal(err)
	}
	if issuer.issued != 2 {
		t.Fatalf("issued %d certificates after renewal, want 2", issuer.issued)
	}
	keyPath := certmagic.StorageKeys.SitePrivateKey(issuer.IssuerKey(), "example.com")
	keyPEM, err := manager.config.Storage.Load(ctx, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	key, err := certmagic.PEMDecodePrivateKey(keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	assertP384(t, key.(*ecdsa.PrivateKey).Public())
	server.Close()
	manager.Stop()

	// A fresh manager must reuse the new cache without contacting an issuer.
	_, reloaded, err := c.ToConfig()
	if err != nil {
		t.Fatal(err)
	}
	defer reloaded.Stop()
	reloaded.config.Issuers = []certmagic.Issuer{issuer}
	cert, err := reloaded.GetCertificate(&tls.ClientHelloInfo{ServerName: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	assertP384(t, leaf.PublicKey)
	if issuer.issued != 2 {
		t.Fatal("cache reload issued another certificate")
	}
	if _, err := os.Stat(filepath.Join(dir, "ezserver-certmagic", filepath.FromSlash(keyPath))); err != nil {
		t.Fatal(err)
	}
	for name, contents := range legacy {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !bytes.Equal(got, contents) {
			t.Fatalf("legacy file %s changed: %q, %v", name, got, err)
		}
	}
}

func TestACMEHostsAndDirectory(t *testing.T) {
	c := &TLSConfig{ACMEHosts: []string{"EXAMPLE.COM.", "bücher.example"}, ACMEDirectoryURL: "https://ca.example/directory"}
	m, err := newACMEManager(c)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	if m.issuer.CA != c.ACMEDirectoryURL || m.issuer.TestCA != "" || !m.issuer.Agreed {
		t.Fatal("ACME directory or terms configuration was not preserved")
	}
	for _, host := range []string{"example.com", "EXAMPLE.COM.", "xn--bcher-kva.example"} {
		if err := m.checkHost(host); err != nil {
			t.Errorf("allowed host %q: %v", host, err)
		}
	}
	// These must fail before trying any network or cache access.
	for _, host := range []string{"other.example", "", "sub.example.com"} {
		if _, err := m.GetCertificate(&tls.ClientHelloInfo{ServerName: host}); err == nil {
			t.Errorf("unexpectedly allowed host %q", host)
		}
	}
	// The manager takes a snapshot of the allowlist.
	c.ACMEHosts[0] = "other.example"
	if err := m.checkHost("other.example"); err == nil {
		t.Fatal("caller mutation changed the allowlist")
	}
}

func TestACMEChallenges(t *testing.T) {
	m, err := newACMEManager(&TLSConfig{ACMEHosts: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	h := &HTTPS{manager: m}
	challenge := acme.Challenge{
		Type: "http-01", Token: "test-token", KeyAuthorization: "test-token.thumbprint",
		Identifier: acme.Identifier{Type: "dns", Value: "example.com"},
	}
	key := path.Join("acme", certmagic.StorageKeys.Safe(m.issuer.IssuerKey()), "challenge_tokens", "example.com.json")
	storeChallenge := func() {
		t.Helper()
		data, err := json.Marshal(challenge)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.config.Storage.Store(context.Background(), key, data); err != nil {
			t.Fatal(err)
		}
	}
	storeChallenge()
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "http://example.com/.well-known/acme-challenge/test-token", nil)
	if !h.HandleAutocertRequest(w, r) || w.Body.String() != challenge.KeyAuthorization {
		t.Fatalf("HTTP challenge not served: %d %q", w.Code, w.Body.String())
	}
	for _, url := range []string{"http://example.com/normal", "http://example.com/.well-known/acme-challenge/wrong-token"} {
		w := httptest.NewRecorder()
		if h.HandleAutocertRequest(w, httptest.NewRequest("GET", url, nil)) || w.Body.Len() != 0 {
			t.Errorf("unexpectedly handled %s", url)
		}
	}
	challenge.Type = "tls-alpn-01"
	storeChallenge()
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	cert, err := m.GetCertificate(&tls.ClientHelloInfo{
		ServerName: "example.com", SupportedProtos: []string{acmez.ACMETLS1Protocol}, Conn: local,
	})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := leaf.VerifyHostname("example.com"); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ext := range leaf.Extensions {
		if ext.Id.String() == "1.3.6.1.5.5.7.1.31" && ext.Critical {
			found = true
		}
	}
	if !found {
		t.Fatal("TLS-ALPN certificate lacks the ACME validation extension")
	}
}

type testIssuer struct {
	key    *ecdsa.PrivateKey
	issued int
}

func newTestIssuer(t *testing.T) *testIssuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &testIssuer{key: key}
}

func (i *testIssuer) IssuerKey() string { return "test-ca" }

func (i *testIssuer) Issue(_ context.Context, csr *x509.CertificateRequest) (*certmagic.IssuedCertificate, error) {
	if err := csr.CheckSignature(); err != nil {
		return nil, err
	}
	key, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P384() {
		return nil, fmt.Errorf("CSR does not use P-384")
	}
	i.issued++
	template := &x509.Certificate{
		SerialNumber: big.NewInt(int64(i.issued)), DNSNames: csr.DNSNames,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, csr.PublicKey, i.key)
	if err != nil {
		return nil, err
	}
	return &certmagic.IssuedCertificate{Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}, nil
}

func testKeyCert(t *testing.T, host string) KeyCert {
	t.Helper()
	issuer := newTestIssuer(t)
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{host}}, issuer.key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := issuer.Issue(context.Background(), csr)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalECPrivateKey(issuer.key)
	if err != nil {
		t.Fatal(err)
	}
	return KeyCert{Key: string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: key})), Certificate: string(cert.Certificate)}
}

func assertP384(t *testing.T, publicKey any) {
	t.Helper()
	key, ok := publicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P384() {
		t.Fatalf("expected ECDSA P-384, got %v", publicKey)
	}
}

func TestStaticTLSConfig(t *testing.T) {
	defaultPair := testKeyCert(t, "default.example")
	namedPair := testKeyCert(t, "named.example")
	c := &TLSConfig{
		Default: defaultPair, Named: map[string]KeyCert{"named.example": namedPair},
		RootCAs: []string{defaultPair.Certificate},
	}
	config, manager, err := c.ToConfig()
	if err != nil {
		t.Fatal(err)
	}
	if manager != nil || config.GetCertificate != nil || config.RootCAs == nil {
		t.Fatal("unexpected static TLS configuration")
	}
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.TLS = config
	server.StartTLS()
	defer server.Close()
	for _, host := range []string{"", "named.example"} {
		conn, err := tls.Dial("tcp", server.Listener.Addr().String(), &tls.Config{
			ServerName: host, InsecureSkipVerify: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		leaf := conn.ConnectionState().PeerCertificates[0]
		conn.Close()
		if host == "" {
			host = "default.example"
		}
		if err := leaf.VerifyHostname(host); err != nil {
			t.Fatal(err)
		}
	}
	c.RootCAs = []string{"invalid PEM"}
	if _, _, err := c.ToConfig(); err != ErrInvalidRootCA {
		t.Fatalf("invalid root CA: %v", err)
	}
}

func TestNamedCertificatesWithACME(t *testing.T) {
	c := &TLSConfig{
		Default: testKeyCert(t, "default.example"),
		Named: map[string]KeyCert{
			"named.example":         testKeyCert(t, "named.example"),
			"xn--bcher-kva.example": testKeyCert(t, "xn--bcher-kva.example"),
		},
		ACMEHosts: []string{"acme.example"},
	}
	config, manager, err := c.ToConfig()
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Stop()
	for _, host := range []string{"named.example", "NAMED.EXAMPLE", "bücher.example"} {
		cert, err := config.GetCertificate(&tls.ClientHelloInfo{ServerName: host})
		if err != nil {
			t.Fatalf("named certificate for %q: %v", host, err)
		}
		name, err := acmeHost(host)
		if err != nil {
			t.Fatal(err)
		}
		if cert != config.NameToCertificate[name] {
			t.Errorf("wrong certificate for %q", host)
		}
	}
	if _, err := config.GetCertificate(&tls.ClientHelloInfo{ServerName: "other.example"}); err == nil {
		t.Fatal("unnamed host bypassed the ACME allowlist")
	}
}

func TestHTTPSACMELifecycle(t *testing.T) {
	c := &TLSConfig{Default: testKeyCert(t, "default.example"), ACMEHosts: []string{"example.com"}}
	h := NewHTTPS(http.NotFoundHandler(), c)
	defer h.Stop()
	occupied, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	port := occupied.Addr().(*net.TCPAddr).Port
	if err := h.Start(port); err == nil {
		t.Fatal("started on an occupied port")
	}
	if h.manager != nil || h.IsRunning() {
		t.Fatal("failed start left an active manager or listener")
	}
	occupied.Close()
	if err := h.Start(port); err != nil {
		t.Fatal(err)
	}
	first := h.manager
	c.ACMEHosts = []string{"new.example"}
	if err := h.SetTLSConfig(c); err != nil {
		t.Fatal(err)
	}
	if h.manager == nil || h.manager == first || h.manager.checkHost("example.com") == nil {
		t.Fatal("reconfiguration did not replace the certificate manager")
	}
	// Stop remains safe even after HTTPS has already stopped this manager.
	first.Stop()
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	if h.manager != nil || h.IsRunning() {
		t.Fatal("stop left an active manager or listener")
	}
	w := httptest.NewRecorder()
	if h.HandleAutocertRequest(w, httptest.NewRequest("GET", "http://new.example/", nil)) {
		t.Fatal("stopped server handled a challenge")
	}
	if err := h.Start(port); err != nil {
		t.Fatal(err)
	}
}
