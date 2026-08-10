import json
from pathlib import Path

from securescan.scanners import dependencies


def test_parses_requirements_txt(tmp_path: Path):
    f = tmp_path / "requirements.txt"
    f.write_text("flask==0.12\nrequests==2.25.0\n# a comment\n\n")
    deps = dependencies.parse_requirements_txt(f)
    assert deps == {"flask": "0.12", "requests": "2.25.0"}


def test_parses_package_json(tmp_path: Path):
    f = tmp_path / "package.json"
    f.write_text(json.dumps({
        "dependencies": {"lodash": "^4.17.15"},
        "devDependencies": {"jquery": "~3.4.0"},
    }))
    deps = dependencies.parse_package_json(f)
    assert deps == {"lodash": "4.17.15", "jquery": "3.4.0"}


def test_flags_known_vulnerable_flask(tmp_path: Path):
    f = tmp_path / "requirements.txt"
    f.write_text("flask==0.12\n")
    findings = dependencies.scan_paths([tmp_path])
    assert any(finding.package == "flask" for finding in findings)


def test_does_not_flag_patched_version(tmp_path: Path):
    f = tmp_path / "requirements.txt"
    f.write_text("flask==2.3.0\n")
    findings = dependencies.scan_paths([tmp_path])
    assert not any(finding.package == "flask" for finding in findings)


def test_flags_log4shell(tmp_path: Path):
    f = tmp_path / "package.json"
    f.write_text(json.dumps({"dependencies": {"log4j-core": "2.14.0"}}))
    findings = dependencies.scan_paths([tmp_path])
    assert any(finding.cve == "CVE-2021-44228" for finding in findings)
