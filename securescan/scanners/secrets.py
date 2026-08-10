"""
Secrets scanner: detects hardcoded credentials, API keys, tokens, and
high-entropy strings that look like leaked secrets.
"""

import math
import re
from dataclasses import dataclass
from pathlib import Path

# Known secret patterns, keyed by a human-readable name.
PATTERNS = {
    "AWS Access Key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "AWS Secret Key": re.compile(r"(?i)aws(.{0,20})?(secret|access)?[_-]?key['\"]?\s*[:=]\s*['\"][A-Za-z0-9/+=]{40}['\"]"),
    "GitHub Token": re.compile(r"gh[pousr]_[A-Za-z0-9]{36,255}"),
    "Generic API Key": re.compile(r"(?i)api[_-]?key['\"]?\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,64}['\"]"),
    "Slack Token": re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,72}"),
    "Private Key Block": re.compile(r"-----BEGIN (RSA|EC|DSA|OPENSSH|PGP) PRIVATE KEY-----"),
    "Generic Password Assignment": re.compile(r"(?i)(password|passwd|pwd)['\"]?\s*[:=]\s*['\"][^'\"\s]{6,}['\"]"),
    "JWT": re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    "Slack Webhook": re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}"),
    "Google API Key": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
}

# File extensions/names we skip entirely (binary, vendored, generated).
SKIP_DIR_NAMES = {".git", "node_modules", "venv", ".venv", "dist", "build", "__pycache__"}
SKIP_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".lock", ".min.js", ".woff", ".ttf"}

ENTROPY_THRESHOLD = 4.3   # bits/char; above this, a token "looks random"
ENTROPY_MIN_LEN = 20      # only check tokens at least this long


@dataclass
class SecretFinding:
    file: str
    line_number: int
    rule: str
    snippet: str
    severity: str = "HIGH"


def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string, in bits per character."""
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    for char_count in _char_counts(data).values():
        p = char_count / length
        entropy -= p * math.log2(p)
    return entropy


def _char_counts(data: str) -> dict:
    counts: dict = {}
    for ch in data:
        counts[ch] = counts.get(ch, 0) + 1
    return counts


def _looks_like_high_entropy_secret(line: str) -> str | None:
    """Look for quoted tokens with high entropy that regex rules missed."""
    for match in re.finditer(r"""['"]([A-Za-z0-9+/_=\-]{%d,})['"]""" % ENTROPY_MIN_LEN, line):
        token = match.group(1)
        if shannon_entropy(token) >= ENTROPY_THRESHOLD:
            return token
    return None


def _should_skip(path: Path) -> bool:
    if any(part in SKIP_DIR_NAMES for part in path.parts):
        return True
    if path.suffix.lower() in SKIP_EXTENSIONS:
        return True
    return False


def scan_file(path: Path) -> list[SecretFinding]:
    findings: list[SecretFinding] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except (OSError, UnicodeDecodeError):
        return findings

    for line_number, line in enumerate(text.splitlines(), start=1):
        for rule_name, pattern in PATTERNS.items():
            if pattern.search(line):
                findings.append(
                    SecretFinding(
                        file=str(path),
                        line_number=line_number,
                        rule=rule_name,
                        snippet=line.strip()[:120],
                    )
                )

        entropy_hit = _looks_like_high_entropy_secret(line)
        if entropy_hit:
            findings.append(
                SecretFinding(
                    file=str(path),
                    line_number=line_number,
                    rule="High-Entropy String",
                    snippet=line.strip()[:120],
                    severity="MEDIUM",
                )
            )

    return findings


def scan_paths(paths: list[Path]) -> list[SecretFinding]:
    all_findings: list[SecretFinding] = []
    for base in paths:
        if base.is_file():
            if not _should_skip(base):
                all_findings.extend(scan_file(base))
            continue
        for file_path in base.rglob("*"):
            if file_path.is_file() and not _should_skip(file_path):
                all_findings.extend(scan_file(file_path))
    return all_findings
