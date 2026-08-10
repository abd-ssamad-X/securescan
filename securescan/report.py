"""
Report generation: renders scan findings as colored CLI output, JSON, or
a standalone HTML report.
"""

import json
from datetime import datetime, timezone

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}

COLORS = {
    "HIGH": "\033[91m",
    "MEDIUM": "\033[93m",
    "LOW": "\033[94m",
    "RESET": "\033[0m",
    "BOLD": "\033[1m",
}


def _severity_key(item: dict) -> int:
    return SEVERITY_ORDER.get(item.get("severity", "LOW"), 3)


def build_summary(secrets, dependencies, code_issues) -> dict:
    all_items = []

    for s in secrets:
        all_items.append({
            "category": "secret",
            "file": s.file,
            "line": s.line_number,
            "rule": s.rule,
            "severity": s.severity,
            "detail": s.snippet,
        })

    for d in dependencies:
        all_items.append({
            "category": "dependency",
            "file": d.file,
            "line": None,
            "rule": f"{d.package}=={d.version} ({d.cve})",
            "severity": d.severity,
            "detail": d.summary,
        })

    for c in code_issues:
        all_items.append({
            "category": "code_pattern",
            "file": c.file,
            "line": c.line_number,
            "rule": c.rule,
            "severity": c.severity,
            "detail": f"{c.snippet}  --  advice: {c.advice}",
        })

    all_items.sort(key=_severity_key)

    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for item in all_items:
        counts[item.get("severity", "LOW")] = counts.get(item.get("severity", "LOW"), 0) + 1

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_findings": len(all_items),
        "counts_by_severity": counts,
        "findings": all_items,
    }


def print_cli_report(summary: dict) -> None:
    total = summary["total_findings"]
    counts = summary["counts_by_severity"]

    print(f"\n{COLORS['BOLD']}SecureScan Report{COLORS['RESET']}")
    print(f"Generated: {summary['generated_at']}")
    print(f"Total findings: {total}  "
          f"({COLORS['HIGH']}{counts['HIGH']} high{COLORS['RESET']}, "
          f"{COLORS['MEDIUM']}{counts['MEDIUM']} medium{COLORS['RESET']}, "
          f"{COLORS['LOW']}{counts['LOW']} low{COLORS['RESET']})\n")

    if total == 0:
        print("No issues found. Nice work.\n")
        return

    for item in summary["findings"]:
        color = COLORS.get(item["severity"], "")
        location = item["file"]
        if item["line"]:
            location += f":{item['line']}"
        print(f"{color}[{item['severity']}]{COLORS['RESET']} "
              f"{item['category']} — {item['rule']}")
        print(f"    {location}")
        print(f"    {item['detail']}\n")


def write_json_report(summary: dict, output_path: str) -> None:
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)


def write_html_report(summary: dict, output_path: str) -> None:
    rows = ""
    severity_css = {"HIGH": "#e74c3c", "MEDIUM": "#f39c12", "LOW": "#3498db"}

    for item in summary["findings"]:
        location = item["file"] + (f":{item['line']}" if item["line"] else "")
        color = severity_css.get(item["severity"], "#888")
        rows += f"""
        <tr>
          <td><span class="badge" style="background:{color}">{item['severity']}</span></td>
          <td>{item['category']}</td>
          <td>{item['rule']}</td>
          <td><code>{location}</code></td>
          <td>{item['detail']}</td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>SecureScan Report</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; margin: 2rem; background: #0f1117; color: #e6e6e6; }}
  h1 {{ margin-bottom: 0; }}
  .meta {{ color: #999; margin-bottom: 1.5rem; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th, td {{ text-align: left; padding: 0.6rem; border-bottom: 1px solid #2a2d36; font-size: 0.9rem; }}
  th {{ color: #999; text-transform: uppercase; font-size: 0.75rem; letter-spacing: 0.05em; }}
  code {{ background: #1b1e27; padding: 2px 6px; border-radius: 4px; }}
  .badge {{ color: white; padding: 2px 8px; border-radius: 4px; font-size: 0.75rem; font-weight: bold; }}
  .summary {{ display: flex; gap: 1.5rem; margin-bottom: 2rem; }}
  .summary div {{ background: #1b1e27; padding: 1rem 1.5rem; border-radius: 8px; }}
  .summary .count {{ font-size: 1.8rem; font-weight: bold; }}
</style>
</head>
<body>
  <h1>SecureScan Report</h1>
  <p class="meta">Generated: {summary['generated_at']}</p>
  <div class="summary">
    <div>Total<br><span class="count">{summary['total_findings']}</span></div>
    <div>High<br><span class="count" style="color:{severity_css['HIGH']}">{summary['counts_by_severity']['HIGH']}</span></div>
    <div>Medium<br><span class="count" style="color:{severity_css['MEDIUM']}">{summary['counts_by_severity']['MEDIUM']}</span></div>
    <div>Low<br><span class="count" style="color:{severity_css['LOW']}">{summary['counts_by_severity']['LOW']}</span></div>
  </div>
  <table>
    <thead>
      <tr><th>Severity</th><th>Category</th><th>Rule</th><th>Location</th><th>Detail</th></tr>
    </thead>
    <tbody>
      {rows if rows else '<tr><td colspan="5">No issues found.</td></tr>'}
    </tbody>
  </table>
</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)
