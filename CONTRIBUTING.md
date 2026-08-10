# Contributing to SecureScan

Thanks for considering a contribution — new detection rules, language
support, and bug fixes are all welcome.

## Getting started

```bash
git clone https://github.com/yourname/securescan.git
cd securescan
make install-dev
```

## Running tests

```bash
make test
```

All new rules and bug fixes should come with a test in `tests/`. Tests use
plain `pytest` fixtures (`tmp_path`) — no mocking framework needed.

## Adding a detection rule

Each scanner (`securescan/scanners/secrets.py`,
`securescan/scanners/code_patterns.py`) exposes a plain dict/list of rules
near the top of the file:

```python
RULES = [
    (
        "Rule Name",
        re.compile(r"your-regex-here"),
        "HIGH",  # or MEDIUM / LOW
        "One-line remediation advice.",
    ),
    ...
]
```

To add a rule:

1. Add an entry with a clear, specific name and severity.
2. Add a test in the matching `tests/test_*.py` file with a positive case
   (the pattern should fire) and, where useful, a negative case (it should
   *not* fire on safe code).
3. Run `make test` and `make lint` before opening a PR.

## Adding a new dependency ecosystem

`securescan/scanners/dependencies.py` currently parses `requirements.txt`
and `package.json`. To add another ecosystem (e.g. `go.mod`, `Cargo.toml`):

1. Add a `parse_<ecosystem>()` function that returns a `dict[package, version]`.
2. Wire it into `scan_paths()` alongside the existing manifest checks.
3. Add a few entries to `BUNDLED_ADVISORIES` or rely on `--online` (OSV.dev)
   for that ecosystem.

## Code style

- Keep functions small and scanners dependency-free (standard library only).
- Favor explicit, readable regex over cleverness — false positives are
  more costly than a slightly verbose pattern.
- Run `make lint` (uses [ruff](https://docs.astral.sh/ruff/)) before submitting.

## Reporting a false positive / false negative

Open an issue with:
- The snippet of code that triggered (or should have triggered) a finding
- Which scanner and rule was involved
- What you expected to happen

## Pull requests

- Keep PRs focused on one change.
- Update `README.md` if you add a user-facing flag or scanner.
- Add a line to `CHANGELOG.md` under "Unreleased".
