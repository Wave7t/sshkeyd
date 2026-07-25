# Contributing to sshkeyd

Thanks for your interest in improving sshkeyd. This document describes how to set
up the project, the workflow for submitting changes, and the quality bars a pull
request must clear before it can be merged.

## Project context

sshkeyd is a small, privileged, security-sensitive daemon. It writes SSH
`authorized_keys` files on behalf of an unprivileged front-end over mTLS.
Because a bug here can compromise account access on the target host, changes are
held to a higher standard than a typical web service: behavior must be testable,
audited, and default-deny. Please read the [README](README.md) and the security
model section before starting, especially if your change touches the mTLS,
public-key parsing, username resolution, or file-write paths.

## Development setup

You need Go 1.26 or newer. No external services are required for tests.

```bash
git clone git@github.com:Wave7t/sshkeyd.git
cd sshkeyd
go build ./...
go test ./...
```

Unit and integration tests run on macOS and Linux using a temp directory to
simulate a home root and a self-signed CA generated in-process. Tests that need
real root or a real `/home` cannot run in CI and are left to manual / production
verification — please don't add new tests with that dependency.

## Workflow

1. **Fork** the repository and clone your fork.
2. **Create a branch** off `main`:
   ```bash
   git checkout -b feat/my-change main
   ```
3. **Make your change**, keeping it small and focused. Avoid mixing unrelated
   refactors into a feature change.
4. **Add or update tests.** sshkeyd follows a TDD-style loop: write a failing
   test for the behavior, implement until it passes, then refactor. Every bug
   fix should come with a regression test.
5. **Verify locally** before pushing:
   ```bash
   go fmt ./...
   go vet ./...
   go test ./...
   go build ./...
   GOOS=linux GOARCH=amd64 go build -o /tmp/sshkeyd-verify ./cmd/sshkeyd
   ```
   The cross-compile step matters — the production target may be Linux/amd64
   even if you develop on macOS/arm64.
6. **Commit** with a clear message. Use the conventional prefix that matches the
   change:
   - `feat:` a new feature
   - `fix:` a bug fix
   - `refactor:` internal change with no behavior impact
   - `test:` test-only change
   - `docs:` documentation only
   - `chore:` tooling, CI, dependencies
   Keep the subject line to ~72 characters; put detail in the body.
7. **Open a pull request** against `main` and fill in the
   [PR template](.github/PULL_REQUEST_TEMPLATE.md).

## Commit message style

```
feat: reject client certs within 24h of expiry

Adds a configurable grace period in mtls.NewServerConfig so a certificate
that is technically still valid but about to expire is rejected, forcing
rotation before it silently breaks.
```

- Imperative mood in the subject ("add", "reject", "fix").
- Reference issues in the body (`Closes #123`) when applicable.
- One logical change per commit.

## Code style

- Run `gofmt -s` and `goimports` on all Go files. CI rejects unformatted code.
- Run `go vet ./...`; it must be clean.
- Follow Effective Go and the Go Code Review Comments.
- Add or update package-level doc comments when you change a package's public
  surface.
- New configuration fields must be added to `internal/config/config.go` with a
  TOML tag and documented in the README config table and
  `deploy/config.example.toml`.
- New dependencies must be justified in the PR description and reflected in
  `go.mod` / `go.sum`. Prefer the standard library where possible.

## Testing expectations

- Every public function and every error branch should have a test.
- Prefer table-driven tests.
- Tests must not depend on the network, a real database, or root.
- If your change is security-relevant (mTLS, parsing, username resolution, file
  writes), include both a positive and a negative test case.

## Reviewing

A maintainer will review your PR. Be prepared to answer questions and make
revisions. Reviews focus on correctness, security, test coverage, and whether
the change fits the single-purpose, stateless, default-deny design.

Large or risky changes may be asked to land behind a feature flag or in stages.
Security-sensitive changes may require an additional design discussion before
code review begins.

## Reporting security issues

Please do not open a public GitHub issue for security vulnerabilities. See
[SECURITY](.github/SECURITY.md) for how to report them privately. If no
SECURITY.md exists yet, email the maintainer directly.

## License

By contributing, you agree that your contributions will be licensed under the
[MIT License](LICENSE) that covers the project.
