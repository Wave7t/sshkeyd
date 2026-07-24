// Package config loads sshkeyd configuration (TOML + env override).
package config

import (
	"github.com/BurntSushi/toml"
)

type Config struct {
	Listen         string `toml:"listen"`
	CACert         string `toml:"ca_cert"`
	ServerCert     string `toml:"server_cert"`
	ServerKey      string `toml:"server_key"`
	RevokedSerials string `toml:"revoked_serials"`
	HomeRoot       string `toml:"home_root"`
	MinUID         int    `toml:"min_uid"`
	AuditLog       string `toml:"audit_log"`
}

// Load reads a TOML config file. Required fields are validated by the caller.
func Load(path string) (*Config, error) {
	var c Config
	if _, err := toml.DecodeFile(path, &c); err != nil {
		return nil, err
	}
	if c.MinUID == 0 {
		c.MinUID = 1000
	}
	return &c, nil
}
