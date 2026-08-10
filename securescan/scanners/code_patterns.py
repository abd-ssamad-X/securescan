"""
Code pattern scanner: static regex-based detection of common vulnerable
coding patterns (SQL injection, command injection, eval, insecure
deserialization, weak crypto, etc.) across popular languages.
"""

import re
from dataclasses import dataclass
from pathlib import Path

SKIP_DIR_NAMES = {".git", "node_modules", "venv", ".venv", "dist", "build", "__pycache__"}

SCANNED_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".php", ".java", ".rb", ".go"}

# Each rule: (name, regex, severity, advice)
RULES = [
    (
        "SQL Injection (string concatenation)",
        re.compile(r"""(?i)(execute|query)\s*\(\s*['"].*(%s|\+|\.format\(|f['"])"""),
        "HIGH",
        "Use parameterized queries / prepared statements instead of string building.",
    ),
    (
        "Use of eval()",
        re.compile(r"\beval\s*\("),
        "HIGH",
        "Avoid eval() on any input that could be influenced by a user.",
    ),
    (
        "Use of exec()",
        re.compile(r"\bexec\s*\("),
        "HIGH",
        "Avoid exec() with dynamic or user-controlled strings.",
    ),
    (
        "Insecure Deserialization (pickle)",
        re.compile(r"\bpickle\.loads?\s*\("),
        "HIGH",
        "Never unpickle data from an untrusted source; use JSON instead.",
    ),
    (
        "Insecure Deserialization (yaml.load)",
        re.compile(r"yaml\.load\s*\((?!.*Loader=yaml\.SafeLoader)"),
        "HIGH",
        "Use yaml.safe_load() instead of yaml.load().",
    ),
    (
        "Command Injection (os.system / subprocess with shell=True)",
        re.compile(r"(os\.system\s*\(|subprocess\.[a-zA-Z]+\(.*shell\s*=\s*True)"),
        "HIGH",
        "Avoid shell=True; pass args as a list and avoid unsanitized input.",
    ),
    (
        "Command Injection (child_process exec)",
        re.compile(r"child_process\.(exec|execSync)\s*\("),
        "HIGH",
        "Prefer execFile/spawn with an argument array over exec with a shell string.",
    ),
    (
        "Weak Hashing Algorithm (MD5/SHA1)",
        re.compile(r"(?i)\b(hashlib\.md5|hashlib\.sha1|MD5\.new|SHA1\.new)\s*\("),
        "MEDIUM",
        "Use SHA-256 or a dedicated password hash like bcrypt/argon2 for passwords.",
    ),
    (
        "Hardcoded Insecure Random for Security",
        re.compile(r"(?i)(random\.random|Math\.random)\s*\(.*(token|password|secret|key)"),
        "MEDIUM",
        "Use a cryptographically secure RNG (secrets module / crypto.randomBytes).",
    ),
    (
        "Disabled TLS/SSL Verification",
        re.compile(r"(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED)"),
        "HIGH",
        "Never disable certificate verification in production code.",
    ),
    (
        "Debug Mode Enabled",
        re.compile(r"(?i)(DEBUG\s*=\s*True|app\.run\(.*debug\s*=\s*True)"),
        "LOW",
        "Ensure debug mode is disabled before deploying to production.",
    ),
    (
        "Insecure Deserialization (JS eval-like)",
        re.compile(r"new Function\s*\("),
        "MEDIUM",
        "Avoid constructing functions from dynamic strings.",
    ),
    (
        "Path Traversal Risk",
        re.compile(r"(?i)(open|readFile|fs\.readFile)\s*\([^)]*\+\s*(req\.|request\.|params\.|query\.)"),
        "MEDIUM",
        "Sanitize/validate file paths built from user input to prevent traversal.",
    ),
]


@dataclass
class CodeFinding:
    file: str
    line_number: int
    rule: str
    severity: str
    advice: str
    snippet: str


def _should_skip(path: Path) -> bool:
    if any(part in SKIP_DIR_NAMES for part in path.parts):
        return True
    return path.suffix.lower() not in SCANNED_EXTENSIONS


def scan_file(path: Path) -> list[CodeFinding]:
    findings: list[CodeFinding] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except (OSError, UnicodeDecodeError):
        return findings

    for line_number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith(("#", "//", "*")):
            continue
        for rule_name, pattern, severity, advice in RULES:
            if pattern.search(line):
                findings.append(
                    CodeFinding(
                        file=str(path),
                        line_number=line_number,
                        rule=rule_name,
                        severity=severity,
                        advice=advice,
                        snippet=stripped[:120],
                    )
                )
    return findings


def scan_paths(paths: list[Path]) -> list[CodeFinding]:
    all_findings: list[CodeFinding] = []
    for base in paths:
        if base.is_file():
            if not _should_skip(base):
                all_findings.extend(scan_file(base))
            continue
        for file_path in base.rglob("*"):
            if file_path.is_file() and not _should_skip(file_path):
                all_findings.extend(scan_file(file_path))
    return all_findings
