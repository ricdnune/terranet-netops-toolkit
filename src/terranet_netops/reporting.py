"""Offline, dependency-free presentation of audit results."""
from collections import Counter
from html import escape

SEVERITIES = ("high", "medium", "low")


def severity_counts(report):
    counts = Counter(item["severity"] for item in report["findings"])
    return {level: counts[level] for level in SEVERITIES}


def render_table(report):
    counts = severity_counts(report)
    lines = [
        "TERRANET NETOPS | RouterOS static audit",
        "Offline / read-only / heuristic review",
        "",
        f"Findings: {len(report['findings'])} | "
        + " | ".join(f"{level.upper()}: {counts[level]}" for level in SEVERITIES),
        f"Unparsed commands: {report['unparsed_commands']}",
        "",
        f"{'RULE':<9} {'SEVERITY':<9} {'LINE':>6}  FINDING",
        "-" * 78,
    ]
    for item in report["findings"]:
        lines.append(
            f"{item['rule']:<9} {item['severity'].upper():<9} "
            f"{item['line']:>6}  {item['message']}"
        )
    if not report["findings"]:
        lines.append("No findings from the implemented checks.")
    lines.extend(["", report["limitations"]])
    return "\n".join(lines)


def render_html(report):
    counts = severity_counts(report)
    cards = "".join(
        f'<div class="metric {level}"><span>{level.upper()}</span>'
        f'<strong>{counts[level]}</strong></div>' for level in SEVERITIES
    )
    rows = []
    for item in report["findings"]:
        severity = str(item["severity"])
        level = severity if severity in SEVERITIES else "unknown"
        rows.append(
            f'<tr><td><code>{escape(str(item["rule"]))}</code></td>'
            f'<td><span class="pill {level}">{escape(severity.upper())}</span></td>'
            f'<td>{escape(str(item["line"]))}</td>'
            f'<td>{escape(str(item["message"]))}</td></tr>'
        )
    if not rows:
        rows.append('<tr><td colspan="4">No findings from the implemented checks.</td></tr>')
    inventory = "".join(
        f"<li>{escape(str(section))}<strong>{escape(str(count))}</strong></li>"
        for section, count in sorted(report["command_counts"].items())
    ) or "<li>No recognized inventory commands.</li>"
    limitation = escape(str(report["limitations"]))
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Terranet NetOps | RouterOS audit</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f3f6fa;color:#172b41;font:15px/1.6 system-ui,sans-serif}
header{background:#122b43;color:white;padding:32px 24px;border-bottom:4px solid #0e9488}
header div,main{max-width:1060px;margin:auto}header small{color:#a6d9d7;font-weight:700;letter-spacing:2px}
h1{margin:5px 0;font-size:clamp(24px,4vw,36px);line-height:1.2}header p{margin:0;color:#c2d4e5}
main{padding:24px 18px 48px}h2{font-size:19px;margin:0 0 12px}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:20px 0}
.metric,section{background:#fff;border:1px solid #d9e2ec;border-radius:10px;padding:18px}
.metric span{display:block;font-size:11px;font-weight:700;letter-spacing:1px}.metric strong{font-size:30px}
.high{color:#a42232}.medium{color:#935200}.low{color:#22538a}
section{margin:16px 0}.scroll{overflow-x:auto}table{width:100%;border-collapse:collapse;text-align:left}
th{background:#ecf2f6;font-size:12px;letter-spacing:.5px}td,th{padding:12px;border-bottom:1px solid #e0e7ee;vertical-align:top}
.pill{font-weight:700;font-size:12px}ul{list-style:none;margin:0;padding:0}li{display:flex;justify-content:space-between;padding:8px 0;border-bottom:1px solid #e0e7ee}
.notice{border-left:4px solid #0e9488;background:#eaf5f3;padding:14px;border-radius:4px}
footer{font-size:12px;color:#526579}code{white-space:nowrap}
@media print{body{background:white}header{background:white;color:#172b41}header p,header small{color:#172b41}section,.metric{break-inside:avoid}}
</style></head><body>
<header><div><small>TERRANET NETOPS / AUDIT</small><h1>RouterOS configuration review</h1><p>Offline · Read-only · Static heuristics</p></div></header>
<main>
<p class="notice">Review findings manually. A clean report is not a security certification. No connection to a device was made.</p>
<div class="metrics">
""" + f'<div class="metric"><span>TOTAL FINDINGS</span><strong>{len(report["findings"])}</strong></div>' + cards + f"""
</div>
<section><h2>Findings</h2><div class="scroll"><table><thead><tr><th>Rule</th><th>Severity</th><th>Line</th><th>Review item</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div></section>
<section><h2>Recognized configuration commands</h2><p>Counts are commands, not live devices or inventory totals.</p><ul>{inventory}</ul><p>Unparsed commands: {escape(str(report["unparsed_commands"]))}</p></section>
<section><h2>Scope and limitations</h2><p>{limitation}</p><p>Reports can reveal security posture. Store and share them only with authorized recipients.</p></section>
<footer>Terranet NetOps Toolkit · Local, self-contained report · No external resources</footer>
</main></body></html>
"""
