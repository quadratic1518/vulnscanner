"""
Report generation: CSV, HTML, and PDF output for a VulnScanResult.

PDF generation uses reportlab if available; if it isn't installed, the
PDF export raises a clear error telling the user how to install it
(kept optional so the CLI/GUI still work without it for CSV/HTML users).
"""

from __future__ import annotations
import csv
from pathlib import Path

from .engine import VulnScanResult
from .risk import SEVERITY_COLORS, Severity


def write_csv(result: VulnScanResult, path: str | Path) -> Path:
    path = Path(path)
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "Host", "Port", "Protocol", "Service", "Product", "Version",
            "Severity", "CVSS Score", "CVE ID", "Vulnerability", "Remediation Steps",
        ])
        for finding in result.sorted_findings():
            writer.writerow([
                finding.host,
                finding.port,
                finding.protocol,
                finding.service,
                finding.product,
                finding.version,
                finding.severity_label,
                finding.cvss_score if finding.cvss_score is not None else "",
                finding.cve_id,
                finding.vulnerability,
                " | ".join(finding.remediation.all_steps()),
            ])
    return path


def write_html(result: VulnScanResult, path: str | Path) -> Path:
    path = Path(path)
    summary = result.summary

    rows = []
    for finding in result.sorted_findings():
        color = SEVERITY_COLORS[finding.severity]
        steps_html = "".join(f"<li>{step}</li>" for step in finding.remediation.all_steps())
        rows.append(f"""
        <tr>
          <td>{finding.host}</td>
          <td>{finding.port}/{finding.protocol}</td>
          <td>{finding.service}</td>
          <td><span class="badge" style="background:{color}">{finding.severity_label}</span></td>
          <td>{finding.vulnerability}</td>
          <td>{finding.cve_id or "-"}</td>
          <td>{finding.cvss_score if finding.cvss_score is not None else "-"}</td>
          <td><ul class="steps">{steps_html}</ul></td>
        </tr>""")

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Vulnerability Scan Report - {result.target}</title>
<style>
  :root {{
    --bg: #0b0b12;
    --panel: #15151f;
    --border: #3a2a5c;
    --purple: #8b5cf6;
    --text: #eaeaf2;
    --muted: #9a9ab0;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    background: var(--bg);
    color: var(--text);
    font-family: "Segoe UI", Arial, sans-serif;
    margin: 0;
    padding: 32px;
  }}
  h1 {{
    color: var(--purple);
    margin-bottom: 4px;
    font-size: 28px;
  }}
  .subtitle {{ color: var(--muted); margin-bottom: 24px; }}
  .summary {{
    display: flex;
    gap: 16px;
    margin-bottom: 28px;
    flex-wrap: wrap;
  }}
  .stat {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 20px;
    min-width: 110px;
  }}
  .stat .num {{ font-size: 24px; font-weight: 700; }}
  .stat .label {{ font-size: 12px; color: var(--muted); text-transform: uppercase; }}
  table {{
    width: 100%;
    border-collapse: collapse;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow: hidden;
  }}
  th, td {{
    padding: 10px 12px;
    text-align: left;
    border-bottom: 1px solid var(--border);
    font-size: 13px;
    vertical-align: top;
  }}
  th {{
    background: #1e1430;
    color: var(--purple);
    text-transform: uppercase;
    font-size: 11px;
    letter-spacing: 0.05em;
  }}
  .badge {{
    color: #0b0b12;
    font-weight: 700;
    padding: 3px 10px;
    border-radius: 12px;
    font-size: 11px;
  }}
  ul.steps {{ margin: 0; padding-left: 18px; color: var(--muted); }}
  footer {{ margin-top: 24px; color: var(--muted); font-size: 12px; }}
</style>
</head>
<body>
  <h1>Vulnerability Scan Report</h1>
  <div class="subtitle">
    Target: {result.target} &middot;
    Hosts up: {len(result.hosts_up)} &middot;
    Scanned: {result.started_at} &rarr; {result.finished_at}
  </div>

  <div class="summary">
    <div class="stat"><div class="num">{summary.total}</div><div class="label">Total</div></div>
    <div class="stat" style="border-color:{SEVERITY_COLORS[Severity.CRITICAL]}"><div class="num">{summary.critical}</div><div class="label">Critical</div></div>
    <div class="stat"><div class="num">{summary.high}</div><div class="label">High</div></div>
    <div class="stat"><div class="num">{summary.medium}</div><div class="label">Medium</div></div>
    <div class="stat"><div class="num">{summary.low}</div><div class="label">Low</div></div>
    <div class="stat"><div class="num">{summary.info}</div><div class="label">Info</div></div>
  </div>

  <table>
    <thead>
      <tr>
        <th>Host</th><th>Port</th><th>Service</th><th>Severity</th>
        <th>Vulnerability</th><th>CVE ID</th><th>CVSS</th><th>Remediation</th>
      </tr>
    </thead>
    <tbody>
      {"".join(rows) if rows else '<tr><td colspan="8">No open services found.</td></tr>'}
    </tbody>
  </table>

  <footer>Generated by vulnscanner. Only scan systems you own or are authorized to test.</footer>
</body>
</html>"""

    path.write_text(html, encoding="utf-8")
    return path


def write_pdf(result: VulnScanResult, path: str | Path) -> Path:
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import letter
        from reportlab.lib.units import inch
        from reportlab.platypus import (
            SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer,
        )
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    except ImportError as exc:
        raise ImportError(
            "PDF export requires reportlab. Install with: "
            "pip install reportlab --break-system-packages"
        ) from exc

    path = Path(path)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "TitlePurple", parent=styles["Title"], textColor=colors.HexColor("#6d28d9")
    )
    cell_style = ParagraphStyle("Cell", parent=styles["Normal"], fontSize=8, leading=10)

    doc = SimpleDocTemplate(str(path), pagesize=letter,
                            topMargin=0.6 * inch, bottomMargin=0.6 * inch)
    elements = [
        Paragraph("Vulnerability Scan Report", title_style),
        Paragraph(f"Target: {result.target}", styles["Normal"]),
        Paragraph(f"Hosts up: {len(result.hosts_up)}", styles["Normal"]),
        Paragraph(f"Scanned: {result.started_at} &rarr; {result.finished_at}", styles["Normal"]),
        Spacer(1, 14),
    ]

    summary = result.summary
    summary_table = Table(
        [["Total", "Critical", "High", "Medium", "Low", "Info"],
         [summary.total, summary.critical, summary.high, summary.medium, summary.low, summary.info]],
        hAlign="LEFT",
    )
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e1430")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#8b5cf6")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
    ]))
    elements += [summary_table, Spacer(1, 16)]

    header = ["Host", "Port", "Service", "Severity", "Vulnerability", "CVE ID", "CVSS"]
    data = [header]
    for finding in result.sorted_findings():
        data.append([
            finding.host,
            f"{finding.port}/{finding.protocol}",
            finding.service,
            finding.severity_label,
            Paragraph(finding.vulnerability, cell_style),
            finding.cve_id or "-",
            finding.cvss_score if finding.cvss_score is not None else "-",
        ])
    if len(data) == 1:
        data.append(["-", "-", "-", "-", "No open services found.", "-", "-"])

    severity_colors_hex = {
        "CRITICAL": "#E53935", "HIGH": "#FB8C00", "MEDIUM": "#F4B400",
        "LOW": "#43A047", "INFO": "#1E88E5",
    }

    findings_table = Table(
        data,
        colWidths=[0.8*inch, 0.6*inch, 0.7*inch, 0.7*inch, 2.3*inch, 1.0*inch, 0.5*inch],
        repeatRows=1,
    )
    style_cmds = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e1430")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#8b5cf6")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f4f2fa")]),
    ]
    for row_idx, finding_row in enumerate(data[1:], start=1):
        sev = finding_row[3]
        if sev in severity_colors_hex:
            style_cmds.append(
                ("TEXTCOLOR", (3, row_idx), (3, row_idx), colors.HexColor(severity_colors_hex[sev]))
            )
    findings_table.setStyle(TableStyle(style_cmds))
    elements.append(findings_table)

    doc.build(elements)
    return path


def generate(result: VulnScanResult, path: str | Path, fmt: str) -> Path:
    """Dispatch to the right writer based on fmt: 'csv' | 'html' | 'pdf'."""
    fmt = fmt.lower()
    if fmt == "csv":
        return write_csv(result, path)
    if fmt == "html":
        return write_html(result, path)
    if fmt == "pdf":
        return write_pdf(result, path)
    raise ValueError(f"Unsupported report format: {fmt}")
