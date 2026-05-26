"""
ScanIQ — Report Generator
Generates professional PDF and Markdown security reports.
Author: Sunny Bhardwaj
"""

import os
import json
from datetime import datetime
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak
)
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY

SEVERITY_COLORS = {
    "CRITICAL": colors.HexColor("#FF0000"),
    "HIGH": colors.HexColor("#FF6B35"),
    "MEDIUM": colors.HexColor("#FFB800"),
    "LOW": colors.HexColor("#4CAF50"),
    "INFO": colors.HexColor("#2196F3"),
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def generate_reports(analysis: dict, output_dir: str = "reports") -> dict:
    """Generate both PDF and Markdown reports."""
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    target_clean = analysis["target"].replace("://", "_").replace("/", "_").replace(".", "_")

    pdf_path = os.path.join(output_dir, f"scaniq_report_{target_clean}_{timestamp}.pdf")
    md_path = os.path.join(output_dir, f"scaniq_report_{target_clean}_{timestamp}.md")
    json_path = os.path.join(output_dir, f"scaniq_report_{target_clean}_{timestamp}.json")

    _generate_pdf(analysis, pdf_path)
    _generate_markdown(analysis, md_path)
    _generate_json(analysis, json_path)

    print(f"\n[+] Reports generated:")
    print(f"    PDF      : {pdf_path}")
    print(f"    Markdown : {md_path}")
    print(f"    JSON     : {json_path}")

    return {"pdf": pdf_path, "markdown": md_path, "json": json_path}


def _generate_pdf(analysis: dict, path: str):
    """Generate professional PDF report."""
    doc = SimpleDocTemplate(
        path,
        pagesize=letter,
        rightMargin=0.75*inch,
        leftMargin=0.75*inch,
        topMargin=0.75*inch,
        bottomMargin=0.75*inch
    )

    styles = getSampleStyleSheet()
    story = []

    # Custom styles
    title_style = ParagraphStyle(
        "Title", parent=styles["Title"],
        fontSize=28, textColor=colors.HexColor("#1a1a2e"),
        spaceAfter=6
    )
    subtitle_style = ParagraphStyle(
        "Subtitle", parent=styles["Normal"],
        fontSize=12, textColor=colors.HexColor("#16213e"),
        spaceAfter=4
    )
    h1_style = ParagraphStyle(
        "H1", parent=styles["Heading1"],
        fontSize=16, textColor=colors.HexColor("#0f3460"),
        spaceBefore=12, spaceAfter=6,
        borderPad=4
    )
    h2_style = ParagraphStyle(
        "H2", parent=styles["Heading2"],
        fontSize=13, textColor=colors.HexColor("#16213e"),
        spaceBefore=8, spaceAfter=4
    )
    body_style = ParagraphStyle(
        "Body", parent=styles["Normal"],
        fontSize=10, textColor=colors.HexColor("#333333"),
        spaceAfter=4, leading=14
    )
    finding_style = ParagraphStyle(
        "Finding", parent=styles["Normal"],
        fontSize=9, textColor=colors.HexColor("#444444"),
        spaceAfter=3, leading=13
    )

    risk = analysis["risk_score"]
    scan_date = datetime.now().strftime("%B %d, %Y at %H:%M UTC")

    # ── Cover Page ────────────────────────────────────────────────────────────
    story.append(Spacer(1, 1.5*inch))
    story.append(Paragraph("🛡️ ScanIQ", title_style))
    story.append(Paragraph("Security Assessment Report", subtitle_style))
    story.append(Spacer(1, 0.3*inch))
    story.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor("#0f3460")))
    story.append(Spacer(1, 0.3*inch))

    # Cover metadata table
    cover_data = [
        ["Target", analysis["target"]],
        ["Scan Date", scan_date],
        ["Total Findings", str(analysis["total_findings"])],
        ["Risk Level", f"{risk['level']} ({risk['score']}/100)"],
        ["Author", "Sunny Bhardwaj"],
        ["Tool", "ScanIQ v1.0.0"],
    ]
    cover_table = Table(cover_data, colWidths=[1.5*inch, 5*inch])
    cover_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#0f3460")),
        ("TEXTCOLOR", (0, 0), (0, -1), colors.white),
        ("TEXTCOLOR", (1, 0), (1, -1), colors.HexColor("#333333")),
        ("FONTSIZE", (0, 0), (-1, -1), 10),
        ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("ROWBACKGROUNDS", (1, 0), (1, -1), [colors.HexColor("#f8f9fa"), colors.white]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
        ("PADDING", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    story.append(cover_table)
    story.append(Spacer(1, 0.5*inch))

    # Risk score visual
    risk_color = SEVERITY_COLORS.get(risk["level"], colors.gray)
    story.append(Paragraph(
        f'<font color="#{risk_color.hexval()[2:]}" size="14"><b>Overall Risk: {risk["level"]} — Score {risk["score"]}/100</b></font>',
        ParagraphStyle("Risk", parent=styles["Normal"], alignment=TA_CENTER, spaceAfter=6)
    ))

    story.append(PageBreak())

    # ── Executive Summary ─────────────────────────────────────────────────────
    story.append(Paragraph("Executive Summary", h1_style))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#0f3460")))
    story.append(Spacer(1, 0.1*inch))
    story.append(Paragraph(analysis.get("executive_summary", ""), body_style))
    story.append(Spacer(1, 0.2*inch))

    # Severity breakdown table
    story.append(Paragraph("Findings Summary", h2_style))
    sev_counts = risk["severity_counts"]
    sev_data = [["Severity", "Count", "CVSS Range"]]
    for sev, cvss_range in [
        ("CRITICAL", "9.0–10.0"), ("HIGH", "7.0–8.9"),
        ("MEDIUM", "4.0–6.9"), ("LOW", "0.1–3.9"), ("INFO", "N/A")
    ]:
        count = sev_counts.get(sev, 0)
        sev_data.append([sev, str(count), cvss_range])

    sev_table = Table(sev_data, colWidths=[1.5*inch, 1*inch, 2*inch])
    sev_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f3460")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
        ("PADDING", (0, 0), (-1, -1), 6),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#fff5f5"), colors.HexColor("#fff8f0"),
                                               colors.HexColor("#fffbf0"), colors.HexColor("#f0fff4"),
                                               colors.HexColor("#f0f8ff")]),
    ]))
    story.append(sev_table)
    story.append(Spacer(1, 0.2*inch))

    # Priority actions
    story.append(Paragraph("Priority Remediation Actions", h2_style))
    for i, action in enumerate(analysis.get("priority_actions", []), 1):
        story.append(Paragraph(f"{action}", body_style))
    story.append(PageBreak())

    # ── Detailed Findings ─────────────────────────────────────────────────────
    story.append(Paragraph("Detailed Findings", h1_style))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#0f3460")))
    story.append(Spacer(1, 0.1*inch))

    findings = sorted(
        analysis.get("findings", []),
        key=lambda x: SEVERITY_ORDER.get(x.get("severity", "INFO"), 4)
    )

    for i, finding in enumerate(findings, 1):
        sev = finding.get("severity", "INFO")
        sev_color = SEVERITY_COLORS.get(sev, colors.gray)

        # Finding header
        story.append(Paragraph(
            f'<b>Finding {i}: {finding["type"]}</b>',
            ParagraphStyle("FindingTitle", parent=styles["Normal"],
                          fontSize=11, textColor=colors.HexColor("#1a1a2e"),
                          spaceBefore=8, spaceAfter=2)
        ))

        # Finding metadata table
        finding_data = [
            ["Severity", sev],
            ["Target", finding.get("target", "")[:60]],
            ["OWASP", finding.get("owasp", "N/A")],
            ["CVSS Score", str(finding.get("cvss", 0.0))],
        ]
        finding_table = Table(finding_data, colWidths=[1.2*inch, 5.3*inch])
        finding_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f0f0f0")),
            ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#dddddd")),
            ("PADDING", (0, 0), (-1, -1), 4),
            ("BACKGROUND", (1, 0), (1, 0), sev_color),
            ("TEXTCOLOR", (1, 0), (1, 0), colors.white),
            ("FONTNAME", (1, 0), (1, 0), "Helvetica-Bold"),
        ]))
        story.append(finding_table)
        story.append(Spacer(1, 0.05*inch))

        # Detail
        story.append(Paragraph(f"<b>Detail:</b> {finding.get('detail', '')}", finding_style))

        # AI explanation
        if finding.get("ai_explanation"):
            story.append(Paragraph(
                f"<b>AI Analysis:</b> {finding['ai_explanation']}",
                ParagraphStyle("AIExplanation", parent=styles["Normal"],
                              fontSize=9, textColor=colors.HexColor("#2c5f8a"),
                              spaceAfter=3, leading=13,
                              backColor=colors.HexColor("#f0f8ff"),
                              borderPad=4)
            ))

        # Remediation
        story.append(Paragraph(
            f"<b>Remediation:</b> {finding.get('remediation', '')}",
            ParagraphStyle("Remediation", parent=styles["Normal"],
                          fontSize=9, textColor=colors.HexColor("#2d6a4f"),
                          spaceAfter=6, leading=13)
        ))

        story.append(HRFlowable(width="100%", thickness=0.3, color=colors.HexColor("#eeeeee")))

    # ── Footer ────────────────────────────────────────────────────────────────
    story.append(PageBreak())
    story.append(Spacer(1, 2*inch))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#0f3460")))
    story.append(Spacer(1, 0.2*inch))
    story.append(Paragraph(
        "Generated by ScanIQ v1.0.0 | github.com/sunnyoncloud9/scaniq",
        ParagraphStyle("Footer", parent=styles["Normal"],
                      fontSize=8, textColor=colors.HexColor("#888888"),
                      alignment=TA_CENTER)
    ))
    story.append(Paragraph(
        "This report is for authorized security testing only. Handle with confidentiality.",
        ParagraphStyle("Footer2", parent=styles["Normal"],
                      fontSize=8, textColor=colors.HexColor("#888888"),
                      alignment=TA_CENTER)
    ))

    doc.build(story)


def _generate_markdown(analysis: dict, path: str):
    """Generate Markdown report."""
    risk = analysis["risk_score"]
    scan_date = datetime.now().strftime("%Y-%m-%d %H:%M UTC")

    lines = []
    lines.append("# 🛡️ ScanIQ Security Assessment Report\n")
    lines.append(f"**Target:** {analysis['target']}  ")
    lines.append(f"**Scan Date:** {scan_date}  ")
    lines.append(f"**Total Findings:** {analysis['total_findings']}  ")
    lines.append(f"**Risk Level:** {risk['level']} ({risk['score']}/100)  ")
    lines.append(f"**Author:** Sunny Bhardwaj | [GitHub](https://github.com/sunnyoncloud9/scaniq)\n")
    lines.append("---\n")

    lines.append("## 📊 Executive Summary\n")
    lines.append(analysis.get("executive_summary", "") + "\n")

    lines.append("## 🔢 Findings Summary\n")
    lines.append("| Severity | Count |")
    lines.append("|----------|-------|")
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        count = risk["severity_counts"].get(sev, 0)
        lines.append(f"| {sev} | {count} |")

    lines.append("\n## 🎯 Priority Remediation Actions\n")
    for action in analysis.get("priority_actions", []):
        lines.append(f"{action}  ")

    lines.append("\n---\n")
    lines.append("## 🚨 Detailed Findings\n")

    findings = sorted(
        analysis.get("findings", []),
        key=lambda x: SEVERITY_ORDER.get(x.get("severity", "INFO"), 4)
    )

    for i, f in enumerate(findings, 1):
        lines.append(f"### [{f['severity']}] Finding {i}: {f['type']}\n")
        lines.append(f"- **Target:** `{f.get('target', '')}`")
        lines.append(f"- **OWASP:** {f.get('owasp', 'N/A')}")
        lines.append(f"- **CVSS:** {f.get('cvss', 0.0)}")
        lines.append(f"\n**Detail:** {f.get('detail', '')}\n")
        if f.get("ai_explanation"):
            lines.append(f"**AI Analysis:** {f['ai_explanation']}\n")
        lines.append(f"**Remediation:** {f.get('remediation', '')}\n")
        lines.append("---\n")

    lines.append("*Generated by ScanIQ v1.0.0 — github.com/sunnyoncloud9/scaniq*")

    with open(path, "w") as f:
        f.write("\n".join(lines))


def _generate_json(analysis: dict, path: str):
    """Generate JSON report."""
    report = {
        "tool": "ScanIQ",
        "version": "1.0.0",
        "author": "Sunny Bhardwaj",
        "github": "https://github.com/sunnyoncloud9/scaniq",
        "scan_timestamp": datetime.now().isoformat(),
        "target": analysis["target"],
        "risk_score": analysis["risk_score"],
        "executive_summary": analysis["executive_summary"],
        "priority_actions": analysis["priority_actions"],
        "total_findings": analysis["total_findings"],
        "findings": analysis["findings"]
    }
    with open(path, "w") as f:
        json.dump(report, f, indent=2)
