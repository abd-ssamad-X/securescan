# Changelog

All notable changes to this project are documented here.
Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.1.0] - 2026-08-10

### Added
- Secrets scanner: regex rules for AWS/GCP/GitHub/Slack keys, JWTs, private
  key blocks, generic passwords, plus Shannon-entropy detection for
  unclassified high-entropy strings.
- Dependency scanner: parses `requirements.txt` and `package.json`, checks
  against a bundled advisory list, with optional `--online` OSV.dev lookup.
- Code pattern scanner: 13 rules covering SQL injection, `eval`/`exec`,
  insecure deserialization, shell injection, weak hashing, disabled TLS
  verification, and more.
- CLI (`securescan scan`) with CLI/JSON/HTML report output and
  `--fail-on` severity gating for CI use.
- GitHub Actions workflow for CI testing and self-scanning.
- Sample pre-commit hook.
