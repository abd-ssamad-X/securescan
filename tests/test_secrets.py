from pathlib import Path

from securescan.scanners import secrets


def test_detects_aws_key(tmp_path: Path):
    f = tmp_path / "config.py"
    f.write_text('aws_key = "AKIAIOSFODNN7EXAMPLE"\n')
    findings = secrets.scan_file(f)
    assert any(fnd.rule == "AWS Access Key" for fnd in findings)


def test_detects_generic_password(tmp_path: Path):
    f = tmp_path / "settings.py"
    f.write_text('password = "SuperSecretPass123"\n')
    findings = secrets.scan_file(f)
    assert any(fnd.rule == "Generic Password Assignment" for fnd in findings)


def test_no_false_positive_on_clean_file(tmp_path: Path):
    f = tmp_path / "clean.py"
    f.write_text('def add(a, b):\n    return a + b\n')
    findings = secrets.scan_file(f)
    assert findings == []


def test_entropy_detection():
    high_entropy = "aB3$kL9!qZ7&mP2@xR5#"
    low_entropy = "aaaaaaaaaaaaaaaaaaaa"
    assert secrets.shannon_entropy(high_entropy) > secrets.shannon_entropy(low_entropy)


def test_skips_binary_and_vendor_dirs(tmp_path: Path):
    vendor_dir = tmp_path / "node_modules"
    vendor_dir.mkdir()
    f = vendor_dir / "leaked.js"
    f.write_text('const key = "AKIAIOSFODNN7EXAMPLE";\n')
    findings = secrets.scan_paths([tmp_path])
    assert findings == []
