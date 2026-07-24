package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	os.WriteFile(path, []byte(`
listen          = "172.17.0.1:9222"
ca_cert         = "/etc/sshkeyd/ca.pem"
server_cert     = "/etc/sshkeyd/server.crt"
server_key      = "/etc/sshkeyd/server.key"
revoked_serials = "/etc/sshkeyd/revoked-serials.txt"
home_root       = "/home"
min_uid         = 1000
audit_log       = "/var/log/sshkeyd.log"
`), 0o600)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Listen != "172.17.0.1:9222" {
		t.Errorf("Listen = %q", cfg.Listen)
	}
	if cfg.MinUID != 1000 {
		t.Errorf("MinUID = %d", cfg.MinUID)
	}
	if cfg.HomeRoot != "/home" {
		t.Errorf("HomeRoot = %q", cfg.HomeRoot)
	}
}
