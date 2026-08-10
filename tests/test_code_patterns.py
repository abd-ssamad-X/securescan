from pathlib import Path

from securescan.scanners import code_patterns


def test_detects_eval(tmp_path: Path):
    f = tmp_path / "app.py"
    f.write_text("result = eval(user_input)\n")
    findings = code_patterns.scan_file(f)
    assert any(fnd.rule == "Use of eval()" for fnd in findings)


def test_detects_pickle_loads(tmp_path: Path):
    f = tmp_path / "app.py"
    f.write_text("import pickle\ndata = pickle.loads(raw_bytes)\n")
    findings = code_patterns.scan_file(f)
    assert any("Deserialization" in fnd.rule for fnd in findings)


def test_detects_shell_true(tmp_path: Path):
    f = tmp_path / "app.py"
    f.write_text("subprocess.run(cmd, shell=True)\n")
    findings = code_patterns.scan_file(f)
    assert any("Command Injection" in fnd.rule for fnd in findings)


def test_detects_disabled_tls_verification(tmp_path: Path):
    f = tmp_path / "client.py"
    f.write_text("requests.get(url, verify=False)\n")
    findings = code_patterns.scan_file(f)
    assert any("TLS" in fnd.rule for fnd in findings)


def test_clean_file_has_no_findings(tmp_path: Path):
    f = tmp_path / "clean.py"
    f.write_text("def greet(name):\n    return f'Hello, {name}'\n")
    findings = code_patterns.scan_file(f)
    assert findings == []


def test_ignores_non_scanned_extensions(tmp_path: Path):
    f = tmp_path / "notes.txt"
    f.write_text("eval(dangerous_stuff)\n")
    findings = code_patterns.scan_paths([tmp_path])
    assert findings == []
