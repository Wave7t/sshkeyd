package main_test

// End-to-end test for sshkeyd: spin a REAL mTLS HTTP server (server cert from
// a freshly generated CA) against a temp home_root + temp audit log, then POST
// /v1/keys/add with a client cert and assert the key lands in authorized_keys.
//
// This is the only test that exercises the full wiring the production main()
// uses: mtls.NewServerConfig -> api.NewHandler(store, auditLog) over a real
// tcp listener with ListenAndServeTLS. It deliberately does NOT exec the
// sshkeyd binary (that would couple it to a config file on disk); instead it
// assembles the same components in-process, which is what "end-to-end" means
// at the package level here.

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sshkeyd/internal/api"
	"sshkeyd/internal/audit"
	"sshkeyd/internal/mtls"
	"sshkeyd/internal/sshkey"
)

// TestEndToEnd exercises the happy path: a client with a valid mTLS cert POSTs
// an ed25519 key for "alice"; the server writes it to
// <homeRoot>/alice/.ssh/authorized_keys.
func TestEndToEnd(t *testing.T) {
	dir := t.TempDir()

	// --- CA + server + client certs via the exported mtls test generators ---
	// GenCA/GenLeaf produce DER cert + PKCS8 key; we PEM-encode with the
	// correct block types ("CERTIFICATE", "PRIVATE KEY") for the TLS layer.
	ca, caKey := mtls.GenCA()
	serverDER, serverKey := mtls.GenLeaf("sshkeyd", ca, caKey)
	clientDER, clientKey := mtls.GenLeaf("homepage", ca, caKey)

	caPath := filepath.Join(dir, "ca.pem")
	mustWritePEM(t, caPath, "CERTIFICATE", ca.Raw)
	mustWritePEM(t, filepath.Join(dir, "server.crt"), "CERTIFICATE", serverDER)
	mustWritePEMKey(t, filepath.Join(dir, "server.key"), serverKey)
	mustWriteFile(t, filepath.Join(dir, "revoked.txt"), []byte{})

	// --- server TLS config (require + verify client cert against CA) ---
	tlsCfg, err := mtls.NewServerConfig(
		filepath.Join(dir, "server.crt"),
		filepath.Join(dir, "server.key"),
		caPath,
		filepath.Join(dir, "revoked.txt"),
	)
	if err != nil {
		t.Fatalf("NewServerConfig: %v", err)
	}

	// --- store + handler wired exactly like production main() ---
	homeRoot := filepath.Join(dir, "home")
	store := sshkey.NewStore(homeRoot, 0, e2eResolver{root: homeRoot})
	auditLog, err := audit.NewFileLogger(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatalf("NewFileLogger: %v", err)
	}
	defer auditLog.Close()
	handler := api.NewHandler(store, auditLog)

	// --- start the server on an ephemeral port ---
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{TLSConfig: tlsCfg, Handler: handler}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	defer srv.Close()

	// --- client with a cert issued by the same CA ---
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	pair, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: clientKey}),
	)
	if err != nil {
		t.Fatalf("client keypair: %v", err)
	}
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:      pool,
				Certificates: []tls.Certificate{pair},
				// genLeaf embeds a 127.0.0.1 IP SAN so the client can verify the
				// server cert served on 127.0.0.1.
				MinVersion: tls.VersionTLS12,
			},
		},
		Timeout: 5 * time.Second,
	}

	addr := "https://" + ln.Addr().String()
	body := strings.NewReader(`{"ssh_username":"alice","key_type":"ssh-ed25519","pubkey_b64":"AAAAC3NzaC1lZDI1NTE5AAAAIEp9EKh/lQPQ0Z4l078xPXibMagjkseCAGkiANU5ILMw","fingerprint":"SHA256:P6SnK6crDlDwlxZK1Agoyp0YprIa7uhgjnx3zu0qYXM","label":"e2e"}`)
	resp, err := client.Post(addr+"/v1/keys/add", "application/json", body)
	if err != nil {
		t.Fatalf("Post /v1/keys/add: %v", err)
	}
	defer resp.Body.Close()
	respBytes, _ := io.ReadAll(resp.Body)

	var r map[string]any
	if err := json.Unmarshal(respBytes, &r); err != nil {
		t.Fatalf("decode response %q: %v", respBytes, err)
	}
	if r["ok"] != true {
		t.Fatalf("resp=%s", respBytes)
	}

	// --- the real assertion: key landed on disk under alice's .ssh ---
	data, err := os.ReadFile(filepath.Join(homeRoot, "alice", ".ssh", "authorized_keys"))
	if err != nil {
		t.Fatalf("read authorized_keys: %v", err)
	}
	if !strings.Contains(string(data), "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEp9EKh") {
		t.Errorf("authorized_keys=%q does not contain the added key", data)
	}
	if !strings.Contains(string(data), "e2e") {
		t.Errorf("authorized_keys=%q missing label comment", data)
	}

	// --- audit log captured the add ---
	auditData, _ := os.ReadFile(filepath.Join(dir, "audit.log"))
	if !strings.Contains(string(auditData), `"op":"add"`) || !strings.Contains(string(auditData), `"ssh_username":"alice"`) {
		t.Errorf("audit.log=%q missing add entry", auditData)
	}
}

// TestEndToEndRejectsNoClientCert confirms the mTLS requirement is actually
// enforced end-to-end: a client with no cert cannot reach the handler.
func TestEndToEndRejectsNoClientCert(t *testing.T) {
	dir := t.TempDir()
	ca, caKey := mtls.GenCA()
	serverDER, serverKey := mtls.GenLeaf("sshkeyd", ca, caKey)
	caPath := filepath.Join(dir, "ca.pem")
	mustWritePEM(t, caPath, "CERTIFICATE", ca.Raw)
	mustWritePEM(t, filepath.Join(dir, "server.crt"), "CERTIFICATE", serverDER)
	mustWritePEMKey(t, filepath.Join(dir, "server.key"), serverKey)
	mustWriteFile(t, filepath.Join(dir, "revoked.txt"), []byte{})

	tlsCfg, err := mtls.NewServerConfig(
		filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key"),
		caPath, filepath.Join(dir, "revoked.txt"))
	if err != nil {
		t.Fatal(err)
	}
	homeRoot := filepath.Join(dir, "home")
	store := sshkey.NewStore(homeRoot, 0, e2eResolver{root: homeRoot})
	auditLog, _ := audit.NewFileLogger(filepath.Join(dir, "audit.log"))
	defer auditLog.Close()
	handler := api.NewHandler(store, auditLog)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	srv := &http.Server{TLSConfig: tlsCfg, Handler: handler}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(ca)
	// No Certificates on the client config -> server must reject the handshake.
	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
		Timeout:   5 * time.Second,
	}
	_, err = client.Post("https://"+ln.Addr().String()+"/v1/keys/add", "application/json", strings.NewReader("{}"))
	if err == nil {
		t.Fatal("expected TLS handshake failure for cert-less client, got nil err")
	}
}

// e2eResolver is a UserResolver that maps any well-shaped username to a home
// dir under root, creating it (owned by the running test process) on Lookup.
// It mirrors sshkey.fakeResolverForShared but is local to this test so we
// don't depend on an internal package's test-only helper.
type e2eResolver struct {
	root string
}

func (r e2eResolver) Lookup(username string) (*sshkey.User, error) {
	uid := os.Getuid()
	gid := os.Getgid()
	home := filepath.Join(r.root, username)
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		return nil, err
	}
	if err := os.Chown(home, uid, gid); err != nil {
		// Chown can fail (EPERM) when running as non-root inside some sandboxes
		// even on dirs we own. That is fine for the test — ValidateUser checks
		// the .ssh dir owner separately; the home dir ownership check only
		// fires under root. Ignore the error rather than aborting.
		_ = err
	}
	if err := os.Chown(filepath.Join(home, ".ssh"), uid, gid); err != nil {
		_ = err
	}
	return &sshkey.User{Username: username, UID: uid, GID: gid, HomeDir: home}, nil
}

// mustWritePEM writes a DER blob as a single-block PEM file.
func mustWritePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	mustWriteFile(t, path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
}

// mustWritePEMKey writes a PKCS8 private key with the "PRIVATE KEY" block type
// (matches what genLeaf produces and what tls.LoadX509KeyPair expects).
func mustWritePEMKey(t *testing.T, path string, der []byte) {
	t.Helper()
	mustWriteFile(t, path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func mustWriteFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}
