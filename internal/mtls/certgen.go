// Package mtls cert generation helpers shared across test binaries.
//
// This is a regular (non-_test.go) source file so that its exported helpers
// GenCA / GenLeaf are visible to OTHER packages' test binaries (e.g.
// cmd/sshkeyd's end-to-end test), which is impossible from an _test.go file:
// _test.go files are compiled only into the SAME package's test archive and
// are invisible to importers. This mirrors the precedent already established
// in internal/sshkey/store_test_helpers.go (see its comment for the rationale).
//
// These symbols are never called from production code paths; the Go linker
// dead-code-eliminates them from the shipped sshkeyd binary, and because they
// are exported, `go vet` does not flag them as unused.
//
// Behaviour preserved verbatim from the original testdata_test.go generators:
//   - RSA-2048 keys;
//   - leaf cert carries a 127.0.0.1 IP SAN (so it can serve AND authenticate
//     as a client when tests dial 127.0.0.1);
//   - leaf private key is marshalled PKCS8, so the PEM block type is
//     "PRIVATE KEY" (not "RSA PRIVATE KEY") — callers must encode accordingly.
package mtls

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"log"
	"math/big"
	"net"
	"time"
)

// tb is the minimal *testing.T surface the generators need (Helper + Fatalf).
// Using our own interface (rather than testing.TB) lets non-test callers pass
// the fatalT shim below. *testing.T satisfies tb.
type tb interface {
	Helper()
	Fatalf(format string, args ...any)
}

// fatalT is a tb shim whose Fatalf maps to log.Fatalf — appropriate for a
// setup helper invoked from a test binary's main setup path where no single
// test's *testing.T is in scope.
type fatalT struct{}

func (fatalT) Helper()                           {}
func (fatalT) Fatalf(format string, args ...any) { log.Fatalf(format, args...) }

// GenCA generates a self-signed test CA certificate + RSA private key. On any
// internal failure it log.Fatals, terminating the calling test binary. Intended
// for test binaries only.
func GenCA() (*x509.Certificate, *rsa.PrivateKey) {
	return genCA(fatalT{})
}

// GenLeaf generates a leaf certificate + PKCS8-encoded RSA private key, signed
// by ca/caKey, with Subject CN=cn, client+server extended key usage, and a
// 127.0.0.1 IP SAN. Returns (certDER, keyPKCS8DER). On internal failure it
// log.Fatals. Intended for test binaries only.
func GenLeaf(cn string, ca *x509.Certificate, caKey *rsa.PrivateKey) (certDER, keyPKCS8DER []byte) {
	return genLeaf(fatalT{}, cn, ca, caKey)
}

// genCA is the internal, t-parameterised generator (used by both the exported
// GenCA wrapper and mtls's own tests, which pass a real *testing.T).
func genCA(t tb) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-ca"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IsCA:         true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("genCA: %v", err)
	}
	cert, _ := x509.ParseCertificate(der)
	return cert, key
}

// genLeaf is the internal, t-parameterised leaf generator.
func genLeaf(t tb, cn string, ca *x509.Certificate, caKey *rsa.PrivateKey) ([]byte, []byte) {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tpl := &x509.Certificate{
		SerialNumber: mustRandSerial(t),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		// Tests serve on 127.0.0.1, so the leaf needs an IP SAN for the peer's
		// server-cert verification to pass.
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("genLeaf: %v", err)
	}
	// PKCS8 marshalling -> PEM block type is "PRIVATE KEY", not "RSA PRIVATE KEY".
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	return der, keyDER
}

func mustRandSerial(t tb) *big.Int {
	t.Helper()
	sn, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		t.Fatalf("mustRandSerial: %v", err)
	}
	return sn
}
