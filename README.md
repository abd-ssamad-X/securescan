# SecureScan

[![CI](https://github.com/yourname/securescan/actions/workflows/scan.yml/badge.svg)](https://github.com/yourname/securescan/actions/workflows/scan.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](pyproject.toml)

A lightweight, dependency-free security auditor for your codebase. Run it as a
pre-commit hook or in CI to catch **hardcoded secrets**, **vulnerable
dependencies**, and **risky code patterns** before they ship.

> Replace `yourname` in the badge URLs above and in `pyproject.toml` with
> your actual GitHub username once you push this repo.

```
$ securescan scan .

SecureScan Report
Generated: 2026-08-10T01:13:41+00:00
Total findings: 5  (5 high, 0 medium, 0 low)

[HIGH] secret — AWS Access Key
    app.py:2
    aws_key = "AKIAIOSFODNN7EXAMPLE"

[HIGH] code_pattern — Insecure Deserialization (pickle)
    app.py:6
    return pickle.loads(raw)  --  advice: Never unpickle data from an untrusted source; use JSON instead.
```

## Why SecureScan?

Most static analysis tools are either heavyweight (needing config files,
servers, or accounts) or narrowly focused on one thing. SecureScan is a
single, dependency-free Python package that covers three of the most common
sources of real-world vulnerabilities in one pass:

| Scanner | What it catches |
|---|---|
| **Secrets** | AWS/GCP keys, GitHub tokens, Slack tokens, JWTs, private key blocks, hardcoded passwords, and high-entropy strings that look like leaked credentials |
| **Dependencies** | Known-vulnerable versions of common packages in `requirements.txt` / `package.json`, with an optional live lookup against [OSV.dev](https://osv.dev) |
| **Code patterns** | SQL injection via string building, `eval`/`exec`, insecure deserialization (`pickle`, unsafe `yaml.load`), shell injection, disabled TLS verification, weak hashing, and more |

## Installation

```bash
git clone https://github.com/yourname/securescan.git
cd securescan
pip install -e .
```

## Usage

```bash
# Scan the current directory
securescan scan .

# Scan specific paths
securescan scan src/ requirements.txt

# Write JSON and HTML reports
securescan scan . --json report.json --html report.html

# Check dependencies against live OSV.dev advisories
securescan scan . --online

# Only fail the build on MEDIUM+ severity findings
securescan scan . --fail-on MEDIUM

# Skip a scanner
securescan scan . --skip deps
```

SecureScan exits with status `1` when a finding at or above `--fail-on`
severity (default `HIGH`) is found — this is what makes it useful as a commit
or CI gate.

## Set it up as a pre-commit hook

```bash
cp hooks/pre-commit .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

Now every `git commit` runs SecureScan against your staged files first.

## Set it up in CI

A ready-to-use GitHub Actions workflow is included at
[`.github/workflows/scan.yml`](.github/workflows/scan.yml). It runs on every
push and pull request to `main`, and uploads the JSON/HTML report as a build
artifact.

## How it works

- **Secrets** — a set of regex rules for common credential formats, plus a
  Shannon-entropy check that flags quoted strings that "look random" even if
  they don't match a known pattern.
- **Dependencies** — parses `requirements.txt` (`==` pins) and `package.json`,
  and checks them against a small bundled advisory list. Pass `--online` to
  additionally query the [OSV.dev](https://osv.dev) API for live advisories.
- **Code patterns** — a curated set of regex rules targeting the OWASP
  Top 10-adjacent issues that are cheap to detect statically: injection,
  insecure deserialization, weak crypto, and misconfiguration.

This is intentionally a **static, regex-based** scanner — fast, dependency-free,
and easy to read and extend. It is not a replacement for a full SAST/DAST
pipeline (e.g. Semgrep, CodeQL) on security-critical projects, but it catches
a large share of real-world footguns with zero setup.

## Development

```bash
make install-dev   # install package + pytest/ruff
make test           # run the test suite
make lint            # run ruff
make scan            # scan this repo and write JSON/HTML reports
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add a new detection rule or
support a new dependency ecosystem.

## Project layout

```
securescan/
├── securescan/
│   ├── scanners/
│   │   ├── secrets.py         # credential & entropy detection
│   │   ├── dependencies.py    # vulnerable package detection
│   │   └── code_patterns.py   # risky code pattern detection
│   ├── cli.py                 # command-line interface
│   └── report.py              # CLI / JSON / HTML report rendering
├── hooks/pre-commit           # sample git hook
├── .github/
│   ├── workflows/scan.yml     # CI: tests + self-scan
│   ├── ISSUE_TEMPLATE/
│   └── PULL_REQUEST_TEMPLATE.md
├── tests/                     # unit tests
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
├── SECURITY.md
├── CHANGELOG.md
├── Makefile
└── pyproject.toml
```

## Extending SecureScan

Each scanner is a plain Python module with a `scan_paths()` function and a
dataclass for findings — adding a new rule is usually a one-line addition to
a `PATTERNS`/`RULES` dict. Contributions of new detection rules, language
support, and advisory data are welcome.

## Roadmap ideas

- [ ] Support Go `go.mod` and Rust `Cargo.toml` dependency scanning
- [ ] Baseline/allowlist file to suppress accepted findings
- [ ] SARIF output for GitHub code scanning integration
- [ ] Configurable rule severity via a `.securescan.yml` config file

## License

MIT — see [LICENSE](LICENSE).
