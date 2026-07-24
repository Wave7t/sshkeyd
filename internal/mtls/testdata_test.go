package mtls

// PEM-writing helpers used only by mtls's own tests. The cert-generation
// helpers (genCA / genLeaf / GenCA / GenLeaf / mustRandSerial / the tb
// interface and fatalT shim) now live in certgen.go so they are visible to
// other packages' test binaries (see certgen.go's package comment).

import (
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
)

func writePEM(t tb, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatalf("writePEM %s: %v", path, err)
	}
}

func writePEMKey(t tb, path string, der []byte) {
	t.Helper()
	// genLeaf produces PKCS8, so the PEM block type must be "PRIVATE KEY"
	// to match what tls.X509KeyPair / LoadX509KeyPair expect for PKCS8.
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("writePEMKey %s: %v", path, err)
	}
}

func formatSerial(n *big.Int) string {
	return n.String()
}

// reference filepath so the import is used even if helpers evolve.
var _ = filepath.Join
