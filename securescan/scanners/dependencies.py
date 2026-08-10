"""
Dependency scanner: parses common manifest files (requirements.txt,
package.json) and flags packages/versions known to be vulnerable.

This ships with a small bundled advisory list so the tool works fully
offline. In `--online` mode it can optionally query the OSV.dev API for
up-to-date advisories (see fetch_online_advisories).
"""

import json
import re
import urllib.request
import urllib.error
from dataclasses import dataclass
from pathlib import Path

# A small, illustrative bundled advisory database.
# Format: package_name -> list of (vulnerable_range_description, cve, summary)
BUNDLED_ADVISORIES = {
    "flask": [("<1.0", "CVE-2018-1000656", "DoS via crafted JSON")],
    "django": [("<2.2.28", "CVE-2022-28346", "SQL injection via QuerySet.explain")],
    "requests": [("<2.20.0", "CVE-2018-18074", "Authorization header leak on redirect")],
    "pyyaml": [("<5.4", "CVE-2020-14343", "Arbitrary code execution via full_load")],
    "lodash": [("<4.17.21", "CVE-2021-23337", "Command injection via template")],
    "express": [("<4.17.3", "CVE-2022-24999", "DoS via qs dependency")],
    "log4j-core": [("<2.17.1", "CVE-2021-44228", "Remote code execution (Log4Shell)")],
    "jquery": [("<3.5.0", "CVE-2020-11022", "XSS via jQuery.htmlPrefilter")],
    "urllib3": [("<1.26.5", "CVE-2021-33503", "ReDoS via crafted URL")],
    "minimist": [("<1.2.6", "CVE-2021-44906", "Prototype pollution")],
}


@dataclass
class DependencyFinding:
    file: str
    package: str
    version: str
    cve: str
    summary: str
    severity: str = "HIGH"


def parse_requirements_txt(path: Path) -> dict[str, str]:
    deps = {}
    for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"^([A-Za-z0-9_.\-]+)\s*==\s*([0-9][A-Za-z0-9.\-]*)", line)
        if match:
            deps[match.group(1).lower()] = match.group(2)
    return deps


def parse_package_json(path: Path) -> dict[str, str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except json.JSONDecodeError:
        return {}
    deps = {}
    for section in ("dependencies", "devDependencies"):
        for name, version in data.get(section, {}).items():
            cleaned = re.sub(r"^[~^>=<\s]+", "", version)
            deps[name.lower()] = cleaned
    return deps


def _version_tuple(version: str) -> tuple:
    parts = re.findall(r"\d+", version)
    return tuple(int(p) for p in parts) if parts else (0,)


def _is_vulnerable(installed: str, constraint: str) -> bool:
    """Very small comparator: supports '<X.Y.Z' style constraints only."""
    if constraint.startswith("<"):
        try:
            return _version_tuple(installed) < _version_tuple(constraint[1:])
        except (ValueError, TypeError):
            return False
    return False


def check_bundled_advisories(deps: dict[str, str], file_label: str) -> list[DependencyFinding]:
    findings = []
    for package, installed_version in deps.items():
        for constraint, cve, summary in BUNDLED_ADVISORIES.get(package, []):
            if _is_vulnerable(installed_version, constraint):
                findings.append(
                    DependencyFinding(
                        file=file_label,
                        package=package,
                        version=installed_version,
                        cve=cve,
                        summary=summary,
                    )
                )
    return findings


def fetch_online_advisories(deps: dict[str, str], ecosystem: str, file_label: str, timeout: int = 5) -> list[DependencyFinding]:
    """Query OSV.dev for real-time advisories. Best-effort; fails silently
    on network errors so the tool still works offline."""
    findings = []
    for package, version in deps.items():
        payload = json.dumps({
            "package": {"name": package, "ecosystem": ecosystem},
            "version": version,
        }).encode("utf-8")
        req = urllib.request.Request(
            "https://api.osv.dev/v1/query",
            data=payload,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as response:
                result = json.loads(response.read().decode("utf-8"))
                for vuln in result.get("vulns", []):
                    findings.append(
                        DependencyFinding(
                            file=file_label,
                            package=package,
                            version=version,
                            cve=vuln.get("id", "UNKNOWN"),
                            summary=(vuln.get("summary") or "See advisory for details")[:150],
                        )
                    )
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
            continue
    return findings


def scan_paths(paths: list[Path], online: bool = False) -> list[DependencyFinding]:
    findings: list[DependencyFinding] = []
    manifests = []

    for base in paths:
        search_root = base if base.is_dir() else base.parent
        manifests.extend(search_root.rglob("requirements*.txt"))
        manifests.extend(search_root.rglob("package.json"))

    for manifest in set(manifests):
        if "node_modules" in manifest.parts or ".git" in manifest.parts:
            continue

        if manifest.name.startswith("requirements"):
            deps = parse_requirements_txt(manifest)
            ecosystem = "PyPI"
        elif manifest.name == "package.json":
            deps = parse_package_json(manifest)
            ecosystem = "npm"
        else:
            continue

        findings.extend(check_bundled_advisories(deps, str(manifest)))
        if online:
            findings.extend(fetch_online_advisories(deps, ecosystem, str(manifest)))

    return findings
