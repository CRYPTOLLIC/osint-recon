"""Report exporters. JSON is the source of truth; Markdown and HTML are
derived from it. Keep this dumb and format-focused — any real analysis
(risk ranking, entity correlation) belongs in Stage 3/4 modules, not here.
"""
from __future__ import annotations

import json
from pathlib import Path

from ..core.models import ScanResult

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>OSINT Recon Report - {target}</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; max-width: 900px;
         margin: 2rem auto; padding: 0 1rem; color: #1a1a1a; }}
  h1 {{ border-bottom: 2px solid #333; padding-bottom: .5rem; }}
  table {{ width: 100%; border-collapse: collapse; margin: 1rem 0 2rem; }}
  th, td {{ text-align: left; padding: .5rem; border-bottom: 1px solid #ddd; font-size: .9rem; }}
  th {{ background: #f4f4f4; }}
  .confidence-confirmed {{ color: #0a7a2e; font-weight: 600; }}
  .confidence-likely {{ color: #a86b00; }}
  .confidence-possible {{ color: #999; }}
  .meta {{ color: #666; font-size: .85rem; }}
  .errors {{ background: #fff3f3; border: 1px solid #f5c2c2; padding: 1rem; border-radius: 6px; }}
</style>
</head>
<body>
<h1>OSINT Recon Report</h1>
<p class="meta">
  Target: <strong>{target}</strong> ({kind})<br>
  Scan window: {started} &rarr; {finished}<br>
  Findings: {count}
</p>
{errors_block}
<table>
<thead><tr><th>Module</th><th>Category</th><th>Value</th><th>Confidence</th><th>Source</th></tr></thead>
<tbody>
{rows}
</tbody>
</table>
</body>
</html>
"""


def to_json(result: ScanResult, path: str | Path) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(result.to_dict(), fh, indent=2)


def to_markdown(result: ScanResult, path: str | Path) -> None:
    d = result.to_dict()
    lines = [
        f"# OSINT Recon Report — {d['target']['raw']}",
        "",
        f"- **Target kind:** {d['target']['kind']}",
        f"- **Scan window:** {d['started_at']} → {d['finished_at']}",
        f"- **Total findings:** {len(d['findings'])}",
        "",
    ]
    if d["errors"]:
        lines.append("## Errors")
        for e in d["errors"]:
            lines.append(f"- ⚠️ {e}")
        lines.append("")

    lines.append("## Findings")
    lines.append("")
    lines.append("| Module | Category | Value | Confidence | Source |")
    lines.append("|---|---|---|---|---|")
    for f in d["findings"]:
        lines.append(
            f"| {f['module']} | {f['category']} | {f['value']} | "
            f"{f['confidence']} | {f['source']} |"
        )

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def to_html(result: ScanResult, path: str | Path) -> None:
    d = result.to_dict()
    rows = []
    for f in d["findings"]:
        rows.append(
            f"<tr><td>{f['module']}</td><td>{f['category']}</td>"
            f"<td>{f['value']}</td>"
            f"<td class='confidence-{f['confidence']}'>{f['confidence']}</td>"
            f"<td>{f['source']}</td></tr>"
        )

    errors_block = ""
    if d["errors"]:
        items = "".join(f"<li>{e}</li>" for e in d["errors"])
        errors_block = f"<div class='errors'><strong>Errors</strong><ul>{items}</ul></div>"

    html = HTML_TEMPLATE.format(
        target=d["target"]["raw"],
        kind=d["target"]["kind"],
        started=d["started_at"],
        finished=d["finished_at"],
        count=len(d["findings"]),
        errors_block=errors_block,
        rows="\n".join(rows) if rows else "<tr><td colspan='5'>No findings.</td></tr>",
    )
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(html)


EXPORTERS = {"json": to_json, "md": to_markdown, "html": to_html}
