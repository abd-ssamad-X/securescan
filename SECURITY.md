# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in SecureScan itself (not a
finding it reports about *your* code, but a flaw in this tool), please do
**not** open a public issue.

Instead, report it privately via GitHub's
[private vulnerability reporting](../../security/advisories/new) feature, or
email the maintainer directly. Include:

- A description of the vulnerability and its potential impact
- Steps to reproduce it
- Any suggested fix, if you have one

We aim to acknowledge reports within 5 business days.

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | ✅ |

## Scope

SecureScan is a static analysis tool. Its detection rules are best-effort
and not a substitute for a full security review — false negatives are a
usability issue, not a vulnerability in the tool itself, and should be filed
as a normal issue rather than through this security process.
