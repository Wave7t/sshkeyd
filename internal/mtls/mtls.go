// Package mtls builds the server-side *tls.Config for sshkeyd: require & verify
// client certs against a private CA, and reject any whose serial is revoked.
package mtls

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strings"
)

// NewServerConfig loads server cert/key + CA, and returns a *tls.Config that
// requires a client cert issued by the CA and whose serial is not revoked.
//
// revokedSerials is the path to a newline-separated file of decimal certificate
// serial numbers (lines starting with '#' and blank lines are ignored).
func NewServerConfig(serverCert, serverKey, caCert, revokedSerials string) (*tls.Config, error) {
	caPEM, err := os.ReadFile(caCert)
	if err != nil {
		return nil, fmt.Errorf("read CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("no CA certs in %s", caCert)
	}
	revoked, err := LoadRevokedSerials(revokedSerials)
	if err != nil {
		return nil, fmt.Errorf("load revoked: %w", err)
	}
	cert, err := tls.LoadX509KeyPair(serverCert, serverKey)
	if err != nil {
		return nil, fmt.Errorf("server keypair: %w", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS12,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			// Go has already validated the chain against ClientCAs by the time this
			// callback runs (RequireAndVerifyClientCert); here we only enforce the
			// serial-revocation list on the leaf.
			if len(rawCerts) == 0 {
				return fmt.Errorf("no client cert")
			}
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			if revoked[leaf.SerialNumber.String()] {
				return fmt.Errorf("client cert revoked (serial %s)", leaf.SerialNumber)
			}
			return nil
		},
	}, nil
}

// LoadRevokedSerials reads a newline-separated list of decimal certificate
// serials. A missing file is treated as an empty list (no revocations) rather
// than an error, so the daemon can boot before the file exists.
func LoadRevokedSerials(path string) (map[string]bool, error) {
	out := map[string]bool{}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out[line] = true
	}
	return out, sc.Err()
}
