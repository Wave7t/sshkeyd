## Summary

What does this change do, and why? One short paragraph linking to the issue if
there is one (`Closes #123`).

## Change type

- [ ] Bug fix (non-breaking change that fixes an issue)
- [ ] New feature (non-breaking change that adds functionality)
- [ ] Breaking change (fix or feature that would cause existing behavior to change)
- [ ] Refactor (no behavior change)
- [ ] Test-only change
- [ ] Documentation
- [ ] Chore / CI / dependencies

## Security considerations

sshkeyd runs as root and writes SSH `authorized_keys`. If this change touches
any of the following, explain what was done to keep the default-deny / least-
privilege guarantees intact:

- mTLS / certificate verification / revocation list loading
- public-key parsing or the key-type whitelist
- `ssh_username` resolution, uid floor, or home-directory ownership checks
- the `authorized_keys` write / remove / list path
- file ownership or permissions on `authorized_keys` or `~/.ssh`
- the audit log content

If none of the above apply, write "N — no security-sensitive paths touched".

## How it was tested

Describe the tests added or updated, and the manual verification performed.
Every bug fix should include a regression test.

```bash
go fmt ./...
go vet ./...
go test ./...
GOOS=linux GOARCH=amd64 go build -o /tmp/sshkeyd-verify ./cmd/sshkeyd
```

## Checklist

- [ ] `go fmt`, `go vet`, and `go test ./...` all pass locally
- [ ] `GOOS=linux GOARCH=amd64 go build ./cmd/sshkeyd` succeeds (cross-compile)
- [ ] New / changed behavior has tests (positive **and** negative cases)
- [ ] No new shell execution, command construction, or database dependency
- [ ] New config fields (if any) are added to `internal/config/config.go`,
      documented in the README config table, and mirrored in
      `deploy/config.example.toml`
- [ ] New public functions have doc comments
- [ ] `go.mod` / `go.sum` updated if dependencies changed, and the change is
      justified below
- [ ] CHANGELOG.md updated under `[Unreleased]` (and a new version section if
      this is a release PR)

## Notes for reviewer

Anything the reviewer should pay special attention to, or context that isn't
obvious from the diff.
