---
name: Bug report
about: Report something that is broken or behaves incorrectly
title: "[bug] "
labels: bug
assignees: ''
---

## Summary

A one or two sentence description of the bug.

## Steps to reproduce

1.
2.
3.

## Expected behavior

What you expected to happen.

## Actual behavior

What happened instead. Include any error messages, audit log lines (redact
fingerprints if they identify a real user), and HTTP responses.

## Environment

- sshkeyd version: (run `sshkeyd -version` or note the commit SHA)
- OS / architecture of the daemon host:
- Go version used to build (if self-built):
- Client service and how it connects (mTLS, base URL):

## Configuration

Paste the relevant `config.toml` fields with **secrets and paths redacted**.
Do not paste private keys, CA keys, or full certificate contents.

## Logs

Paste any relevant audit log lines (`/var/log/sshkeyd.log`) and the daemon's
stderr / journal output. Redact anything sensitive.

```
(paste logs here)
```

## Additional context

Anything else that might help diagnose the issue — a reproducer, a minimal
config, whether it started after an upgrade, etc.
