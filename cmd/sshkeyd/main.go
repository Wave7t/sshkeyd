// Command sshkeyd is the mTLS-protected SSH key management daemon. It loads a
// TOML config, builds the audit log + authorized_keys store, configures a
// require-and-verify-client-cert TLS context against a private CA, and serves
// the /v1/keys/{add,remove,list} HTTP API over it.
package main

import (
	"flag"
	"log"
	"net/http"

	"sshkeyd/internal/api"
	"sshkeyd/internal/audit"
	"sshkeyd/internal/config"
	"sshkeyd/internal/mtls"
	"sshkeyd/internal/sshkey"
)

func main() {
	configPath := flag.String("config", "/etc/sshkeyd/config.toml", "config file path")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("load config %s: %v", *configPath, err)
	}

	// Audit log first: every subsequent request is recorded here.
	auditLog, err := audit.NewFileLogger(cfg.AuditLog)
	if err != nil {
		log.Fatalf("open audit log %s: %v", cfg.AuditLog, err)
	}
	defer auditLog.Close()

	// Store over the real OS user database (passwd lookup + uid floor).
	store := sshkey.NewStore(cfg.HomeRoot, cfg.MinUID, sshkey.OSResolver{})

	// mTLS: require a client cert issued by the private CA, reject revoked serials.
	tlsCfg, err := mtls.NewServerConfig(cfg.ServerCert, cfg.ServerKey, cfg.CACert, cfg.RevokedSerials)
	if err != nil {
		log.Fatalf("mtls config: %v", err)
	}

	// HTTP handler. api.NewHandler wires the store + audit logger; the handler
	// reads client cert CN/serial from r.TLS (set by the TLS layer).
	handler := api.NewHandler(store, auditLog)
	srv := &http.Server{
		Addr:      cfg.Listen,
		TLSConfig: tlsCfg,
		Handler:   handler,
	}

	log.Printf("sshkeyd listening on %s (mTLS)", cfg.Listen)
	// ListenAndServeTLS with empty cert/key args uses the certificates already
	// loaded into srv.TLSConfig by mtls.NewServerConfig.
	if err := srv.ListenAndServeTLS("", ""); err != nil {
		log.Fatalf("server: %v", err)
	}
}
