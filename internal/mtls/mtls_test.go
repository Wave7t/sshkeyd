package mtls

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestServerAcceptsValidClient spins an mTLS server with a freshly generated CA
// and a valid client cert; the client must succeed.
func TestServerAcceptsValidClient(t *testing.T) {
	dir := t.TempDir()
	ca, caKey := genCA(t)
	serverDER, serverKey := genLeaf(t, "sshkeyd", ca, caKey)
	clientDER, clientKey := genLeaf(t, "homepage", ca, caKey)

	caPath := filepath.Join(dir, "ca.pem")
	os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}), 0o600)
	writePEM(t, filepath.Join(dir, "server.crt"), "CERTIFICATE", serverDER)
	writePEMKey(t, filepath.Join(dir, "server.key"), serverKey)
	revPath := filepath.Join(dir, "revoked.txt")
	os.WriteFile(revPath, []byte{}, 0o600)

	cfg, err := NewServerConfig(filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key"), caPath, revPath)
	if err != nil {
		t.Fatalf("NewServerConfig: %v", err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	srv.TLS = cfg
	srv.StartTLS()
	defer srv.Close()

	// client with valid cert
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	ccfg := &tls.Config{RootCAs: pool}
	clientCert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER}),
		// genLeaf emits PKCS8 ("PRIVATE KEY"), not RSA — keep block type in sync with writePEMKey.
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: clientKey}),
	)
	if err != nil {
		t.Fatal(err)
	}
	ccfg.Certificates = []tls.Certificate{clientCert}
	c := srv.Client()
	c.Transport = &http.Transport{TLSClientConfig: ccfg}
	resp, err := c.Get(srv.URL)
	if err != nil {
		t.Fatalf("client Get: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Errorf("status=%d", resp.StatusCode)
	}
}

// TestServerRejectsRevokedClient: place the client cert's serial in revoked.txt.
func TestServerRejectsRevokedClient(t *testing.T) {
	dir := t.TempDir()
	ca, caKey := genCA(t)
	clientDER, clientKey := genLeaf(t, "homepage", ca, caKey)
	serverDER, serverKey := genLeaf(t, "sshkeyd", ca, caKey)
	caPath := filepath.Join(dir, "ca.pem")
	os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}), 0o600)
	writePEM(t, filepath.Join(dir, "server.crt"), "CERTIFICATE", serverDER)
	writePEMKey(t, filepath.Join(dir, "server.key"), serverKey)

	clientCert, _ := x509.ParseCertificate(clientDER)
	revPath := filepath.Join(dir, "revoked.txt")
	os.WriteFile(revPath, []byte(formatSerial(clientCert.SerialNumber)+"\n"), 0o600)

	cfg, err := NewServerConfig(filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key"), caPath, revPath)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	srv.TLS = cfg
	srv.StartTLS()
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(ca)
	pair, _ := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER}),
		// PKCS8 -> "PRIVATE KEY" block type (matches writePEMKey / genLeaf).
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: clientKey}),
	)
	c := srv.Client()
	c.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{pair}}}
	if _, err := c.Get(srv.URL); err == nil {
		t.Error("revoked client was accepted")
	}
}

// keep a reference to time so unused import warnings don't bite if helpers shrink.
var _ = time.Now
