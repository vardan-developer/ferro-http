---
name: Bug report
about: Report a crash, protocol bug, doc mismatch, or unexpected behavior
title: "[Bug]: "
labels: bug
---

## Summary

A clear and concise description of what happened vs what you expected.

## Minimal Reproduction

Paste a minimal Rust snippet, `curl` command, or test case that reproduces the issue:

```rust
// minimal example
```

## Environment

- `ferro-http` version or commit SHA:
- Rust version (`rustc --version`):
- OS and kernel (`uname -a`):
- Active backend (`io_uring`, `epoll`, or `kqueue`):
- OpenSSL version (`openssl version`, if using TLS or HTTP/3):
- Cargo features enabled (default, `acme`, `otlp`, `cache`, `experimental`):

## Logs / Error Output

```text
paste stack trace or error output here
```
