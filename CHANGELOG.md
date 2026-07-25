# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Open-source project scaffolding: MIT `LICENSE`, `README.md`, `CONTRIBUTING.md`,
  `CODE_OF_CONDUCT.md`, `SECURITY.md`, issue and pull-request templates.
- GitHub Actions CI workflow (`ci.yml`) running `gofmt`, `go vet`, `go test` with
  `-race` and coverage, native build, and cross-compilation for `linux/amd64`
  and `linux/arm64` across Go 1.22, 1.23, and `stable`.
- Dependabot configuration for `gomod` (weekly) and `github-actions` (monthly).
- `golangci.yml` baseline lint configuration.
- Keep a Changelog `CHANGELOG.md`.

## [0.1.0] - 2026-07-25

### Added

- mTLS daemon: requires and verifies client certificates against a configured
  private CA (`tls.RequireAndVerifyClientCert`), TLS 1.2 minimum.
- Serial-number revocation: client certificates whose SN appears in
  `revoked-serials.txt` are rejected even when still chain-valid; a missing or
  empty file is treated as "no revocations".
- HTTP API over mTLS with three endpoints:
  - `POST /v1/keys/add` — append a key, idempotent `KEY_EXISTS` on duplicate.
  - `POST /v1/keys/remove` — remove by fingerprint, idempotent `KEY_NOT_FOUND`.
  - `POST /v1/keys/list` — return installed keys (fingerprints, types, comments).
- Server-side public-key re-validation: type whitelist (`ssh-ed25519`,
  `ssh-rsa`, `ecdsa-sha2-nistp256/384/521`), rejection of any options prefix,
  DSS rejection, RSA < 2048-bit rejection, and caller-fingerprint cross-check.
- Safe `ssh_username` resolution via `getpwnam` with uid floor (default 1000),
  non-root, home under `home_root`, and home-owned-by-uid enforcement.
- Atomic `authorized_keys` writes: process-wide mutex + temp-file `fsync` +
  `rename`; explicit `chown`/`chmod 0600`; a `~/.ssh` with wrong ownership or
  overly broad permissions is rejected rather than silently fixed.
- Append-only JSON-line audit log: one line per operation with timestamp, op,
  `ssh_username`, client cert CN + serial, fingerprint, and result. No full
  public keys are logged.
- Stateless design: no database, no shell execution, no command construction;
  `authorized_keys` is the single source of truth.
- TOML configuration with documented fields (`listen`, `ca_cert`, `server_cert`,
  `server_key`, `revoked_serials`, `home_root`, `min_uid`, `audit_log`).
- systemd unit (`sshkeyd.service`) compatible with systemd 219: `Restart=always`,
  `NoNewPrivileges`, `ProtectSystem`, `PrivateTmp`.
- Local CA generation tooling (`deploy/ca/gen.sh` using `cfssl`) with an OpenSSL
  1.0.2k fallback documented in the README.
- Single static binary, cross-compiled (`GOOS=linux GOARCH=amd64`); the target
  host needs no Go toolchain, no `cfssl`, and no CA private key.

[Unreleased]: https://github.com/Wave7t/sshkeyd/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Wave7t/sshkeyd/releases/tag/v0.1.0
