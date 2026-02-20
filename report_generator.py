"""
report_generator.py - Enterprise-Style PDF Report Generator
Uses ReportLab Platypus (flowable-based) to generate professional PDF incident reports.
IMPORTANT: Uses Platypus only, not canvas API, as specified.
"""

import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Optional

logger = logging.getLogger(__name__)

REPORTS_DIR = "reports"
os.makedirs(REPORTS_DIR, exist_ok=True)

# Color palette for SOC-style reports
COLORS = {
    "dark_blue": "#003366",
    "medium_blue": "#0066CC",
    "light_blue": "#E6F0FF",
    "red": "#CC0000",
    "orange": "#FF6600",
    "green": "#006600",
    "yellow": "#FFCC00",
    "gray": "#666666",
    "light_gray": "#F5F5F5",
    "white": "#FFFFFF",
    "black": "#000000"
}

SEVERITY_COLORS = {
    "Critical": "#CC0000",
    "High": "#FF6600",
    "Medium": "#FFCC00",
    "Low": "#006600",
    "Info": "#0066CC"
}


def _format_to_ist(ts_str: str) -> str:
    """Convert UTC ISO timestamp string to IST formatted string."""
    try:
        if not ts_str or ts_str == "N/A":
            return ts_str
        # Parse ISO format (handle Z if present)
        dt = datetime.fromisoformat(ts_str.replace('Z', '+00:00'))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        
        ist_time = dt.astimezone(timezone(timedelta(hours=5, minutes=30)))
        return ist_time.strftime('%Y-%m-%d %H:%M:%S IST')
    except Exception:
        return str(ts_str)


def generate_incident_pdf(incident: dict) -> Optional[str]:
    """
    Generate an enterprise-grade PDF incident report using ReportLab Platypus.
    
    Args:
        incident: Complete incident report dictionary from ReportWriterAgent
        
    Returns:
        Path to generated PDF file, or None if generation fails
    """
    try:
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
            HRFlowable, PageBreak, KeepTogether
        )
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT, TA_JUSTIFY
        from reportlab.lib.pagesizes import letter
        from reportlab.lib.units import inch
        from reportlab.lib import colors

        incident_id = incident.get("incident_id", "UNKNOWN")
        filename = os.path.join(REPORTS_DIR, f"{incident_id}.pdf")

        # ── Document Setup ─────────────────────────────────────────────
        doc = SimpleDocTemplate(
            filename,
            pagesize=letter,
            leftMargin=0.75 * inch,
            rightMargin=0.75 * inch,
            topMargin=1.0 * inch,
            bottomMargin=0.75 * inch,
            title=f"Incident Report - {incident_id}",
            author="Network Threat AI System"
        )

        # ── Custom Styles ──────────────────────────────────────────────
        base_styles = getSampleStyleSheet()

        report_title = ParagraphStyle(
            "ReportTitle",
            fontSize=20, fontName="Helvetica-Bold",
            textColor=colors.HexColor(COLORS["dark_blue"]),
            spaceAfter=12, alignment=TA_CENTER
        )
        section_header = ParagraphStyle(
            "SectionHeader",
            fontSize=12, fontName="Helvetica-Bold",
            textColor=colors.HexColor(COLORS["medium_blue"]),
            spaceBefore=12, spaceAfter=12,
            borderPad=4
        )
        body_text = ParagraphStyle(
            "BodyText",
            fontSize=9, fontName="Helvetica",
            leading=14, spaceAfter=6, alignment=TA_JUSTIFY
        )
        label_style = ParagraphStyle(
            "LabelStyle",
            fontSize=8, fontName="Helvetica-Bold",
            textColor=colors.HexColor(COLORS["gray"])
        )
        value_style = ParagraphStyle(
            "ValueStyle",
            fontSize=9, fontName="Helvetica",
            textColor=colors.black
        )
        subtitle_style = ParagraphStyle(
            "SubtitleStyle",
            fontSize=10, fontName="Helvetica",
            textColor=colors.HexColor(COLORS["gray"]),
            spaceAfter=6, alignment=TA_CENTER
        )

        story = []

        # ── Page 1: Header ─────────────────────────────────────────────
        story.append(Spacer(1, 0.2 * inch))
        story.append(Paragraph("🔴 NETWORK THREAT INTELLIGENCE REPORT", report_title))
        story.append(Paragraph(
            f"Incident ID: {incident_id} | Generated: {datetime.now(timezone(timedelta(hours=5, minutes=30))).strftime('%Y-%m-%d %H:%M:%S')} GMT+5:30",
            subtitle_style
        ))
        story.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor(COLORS["dark_blue"])))
        story.append(Spacer(1, 0.15 * inch))

        # ── Severity Banner ─────────────────────────────────────────────
        severity = incident.get("severity", "Medium")
        sev_color = colors.HexColor(SEVERITY_COLORS.get(severity, "#FFCC00"))
        sev_table = Table(
            [[Paragraph(f"⚠ SEVERITY: {severity.upper()}  |  RISK SCORE: {incident.get('risk_score', 0):.1f}/100  |  STATUS: {incident.get('status', 'Open').upper()}", 
                       ParagraphStyle("SevStyle", fontSize=11, fontName="Helvetica-Bold",
                                     textColor=colors.white, alignment=TA_CENTER))]],
            colWidths=["100%"]
        )
        sev_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), sev_color),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ]))
        story.append(sev_table)
        story.append(Spacer(1, 0.15 * inch))

        # ── Section 1: Incident Overview ───────────────────────────────
        story.append(Paragraph("1. INCIDENT OVERVIEW", section_header))
        overview_data = [
            ["Incident ID", incident.get("incident_id", "N/A"),
             "Timestamp", _format_to_ist(incident.get("timestamp", "N/A"))],
            ["Attack Type", incident.get("attack_type", "N/A"),
             "Severity", severity],
            ["Risk Score", f"{incident.get('risk_score', 0):.2f} / 100",
             "Anomaly Score", f"{incident.get('anomaly_score', 0):.4f}"],
            ["Confidence", f"{incident.get('confidence', 0):.1f}%",
             "Status", incident.get("status", "Open")]
        ]
        story.append(_build_overview_table(overview_data, colors))
        story.append(Spacer(1, 0.1 * inch))

        # ── Section 2: Network Details ─────────────────────────────────
        story.append(Paragraph("2. NETWORK DETAILS", section_header))
        network_data = [
            ["Source IP", incident.get("source_ip", "N/A"),
             "Destination IP", incident.get("destination_ip", "N/A")],
            ["Protocol", incident.get("protocol", "N/A"),
             "Destination Port", str(incident.get("destination_port", "N/A"))],
            ["Packet Size", f"{incident.get('packet_size', 0)} bytes",
             "Detection Method", incident.get("detection_method", "ML")]
        ]
        story.append(_build_overview_table(network_data, colors))
        story.append(Spacer(1, 0.1 * inch))

        # ── Section 3: Executive Summary ───────────────────────────────
        story.append(Paragraph("3. EXECUTIVE SUMMARY", section_header))
        story.append(Paragraph(incident.get("executive_summary", "N/A"), body_text))
        story.append(Spacer(1, 0.1 * inch))

        # ── Section 4: XAI Explanation ─────────────────────────────────
        story.append(Paragraph("4. EXPLAINABLE AI (XAI) ANALYSIS", section_header))
        xai = incident.get("xai_explanation", {})
        story.append(Paragraph(
            f"<b>Key Detection Indicators:</b> {', '.join(xai.get('top_features', []))}",
            body_text
        ))
        story.append(Paragraph(
            f"<b>Impact Analysis:</b> {xai.get('impact', 'N/A')}",
            body_text
        ))

        # Feature impacts table
        feature_impacts = xai.get("feature_impacts", [])
        if feature_impacts:
            story.append(Spacer(1, 0.08 * inch))
            fi_header = [["Feature", "Value", "Importance", "Direction"]]
            fi_rows = [
                [
                    f["feature"], str(round(f.get("value", 0), 4)),
                    str(round(f.get("importance", 0), 4)), f.get("direction", "N/A")
                ]
                for f in feature_impacts[:5]
            ]
            fi_table = Table(fi_header + fi_rows, colWidths=[2.5 * inch, 1.2 * inch, 1.2 * inch, 1.2 * inch])
            fi_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(COLORS["medium_blue"])),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor(COLORS["light_gray"])),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor(COLORS["light_gray"])]),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor(COLORS["gray"])),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ]))
            story.append(fi_table)

        story.append(Spacer(1, 0.1 * inch))

        # ── Section 5: MITRE ATT&CK ────────────────────────────────────
        story.append(Paragraph("5. MITRE ATT&CK MAPPING", section_header))
        mitre_data = [
            ["Technique ID", incident.get("mitre_id", "N/A"),
             "Tactic", incident.get("mitre_tactic", "N/A")],
            ["Technique Name", incident.get("mitre_name", "N/A"),
             "Reference", incident.get("mitre_url", "N/A")]
        ]
        story.append(_build_overview_table(mitre_data, colors))
        if incident.get("mitre_detection"):
            story.append(Spacer(1, 0.06 * inch))
            story.append(Paragraph(
                f"<b>Detection Guidance:</b> {incident.get('mitre_detection', 'N/A')}",
                body_text
            ))
        story.append(Spacer(1, 0.1 * inch))

        # ── Section 6: Risk Justification ──────────────────────────────
        story.append(Paragraph("6. RISK SCORE JUSTIFICATION", section_header))
        story.append(Paragraph(incident.get("risk_justification", "N/A"), body_text))
        story.append(Spacer(1, 0.1 * inch))

        # ── Section 7: Recommended Mitigation ──────────────────────────
        story.append(Paragraph("7. RECOMMENDED MITIGATION STEPS", section_header))
        steps = incident.get("mitigation_steps", [])
        if steps:
            step_data = [[f"Step {i + 1}", step] for i, step in enumerate(steps)]
            step_table = Table(step_data, colWidths=[0.8 * inch, 5.7 * inch])
            step_table.setStyle(TableStyle([
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (1, 0), (1, -1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("ROWBACKGROUNDS", (0, 0), (-1, -1),
                 [colors.white, colors.HexColor(COLORS["light_gray"])]),
                ("LINEBELOW", (0, 0), (-1, -1), 0.5, colors.HexColor(COLORS["gray"]))
            ]))
            story.append(step_table)
        story.append(Spacer(1, 0.1 * inch))

        # ── Section 8: Business Impact ─────────────────────────────────
        story.append(Paragraph("8. BUSINESS IMPACT", section_header))
        story.append(Paragraph(incident.get("business_impact", "N/A"), body_text))
        story.append(Spacer(1, 0.1 * inch))

        # ── Section 9: IOC Indicators ──────────────────────────────────
        story.append(Paragraph("9. INDICATORS OF COMPROMISE (IOCs)", section_header))
        iocs = incident.get("ioc_indicators", [])
        if iocs:
            ioc_text = " | ".join(iocs)
            story.append(Paragraph(ioc_text, body_text))
        story.append(Spacer(1, 0.1 * inch))

        # ── Footer ─────────────────────────────────────────────────────
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor(COLORS["gray"])))
        story.append(Paragraph(
            f"Report generated by Network Threat AI System v1.0 | {datetime.now(timezone(timedelta(hours=5, minutes=30))).strftime('%Y-%m-%d %H:%M:%S')} GMT+5:30 | CONFIDENTIAL",
            ParagraphStyle("FooterStyle", fontSize=7, textColor=colors.HexColor(COLORS["gray"]), alignment=TA_CENTER)
        ))

        # Build PDF
        doc.build(story)
        logger.info(f"PDF report generated: {filename}")
        return filename

    except Exception as e:
        logger.error(f"PDF generation error: {e}", exc_info=True)
        return None


def _build_overview_table(data: list, colors):
    """Build a two-column key-value table for overview sections."""
    from reportlab.platypus import Table, TableStyle
    from reportlab.lib import colors as rl_colors

    col_w = [1.2, 2.0, 1.2, 2.0]
    table = Table(data, colWidths=[w * 72 for w in col_w])  # Convert inches to points
    table.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("TEXTCOLOR", (0, 0), (0, -1), rl_colors.HexColor(COLORS["gray"])),
        ("TEXTCOLOR", (2, 0), (2, -1), rl_colors.HexColor(COLORS["gray"])),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("BACKGROUND", (0, 0), (-1, -1), rl_colors.HexColor(COLORS["light_gray"])),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1),
         [rl_colors.white, rl_colors.HexColor(COLORS["light_gray"])]),
        ("GRID", (0, 0), (-1, -1), 0.5, rl_colors.HexColor("#CCCCCC")),
    ]))
    return table
