"""Build the maintenance PDF report."""

from datetime import date
from html import escape
from io import BytesIO

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .database import get_risks

_NAVY = colors.HexColor("#17324d")
_MUTED = colors.HexColor("#5b6b7a")
_LINE = colors.HexColor("#d7dee6")
_PALE = colors.HexColor("#f5f8fa")
_PAGE_WIDTH, _PAGE_HEIGHT = landscape(A4)


def _score_text(score):
    return f"{score:.0f}" if float(score).is_integer() else f"{score:.1f}"


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(_MUTED)
    canvas.drawString(
        10 * mm,
        6 * mm,
        "Factory Risk Check | Simplified risk model, not an official standard",
    )
    canvas.drawRightString(
        _PAGE_WIDTH - 10 * mm,
        6 * mm,
        f"Page {doc.page}",
    )
    canvas.restoreState()


def _paragraph(text, style):
    return Paragraph(escape(str(text)), style)


def build_report(db_path, zone=None):
    """Return a PDF as bytes with asset, problem, action, and due date."""
    items = get_risks(db_path, zone=zone, limit=None)

    buffer = BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=landscape(A4),
        leftMargin=10 * mm,
        rightMargin=10 * mm,
        topMargin=10 * mm,
        bottomMargin=14 * mm,
        title="Maintenance Risk Report",
        author="Factory Risk Check",
    )

    sample = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle", parent=sample["Title"],
        fontName="Helvetica-Bold", fontSize=18, leading=22,
        textColor=_NAVY, alignment=0, spaceAfter=2,
    )
    subtitle_style = ParagraphStyle(
        "ReportSubtitle", parent=sample["Normal"],
        fontName="Helvetica", fontSize=9, leading=12,
        textColor=_MUTED, spaceAfter=0,
    )
    body_style = ParagraphStyle(
        "ReportBody", parent=sample["Normal"],
        fontName="Helvetica", fontSize=7.8, leading=10,
        textColor=colors.HexColor("#1f2933"),
    )
    muted_style = ParagraphStyle(
        "ReportMuted", parent=body_style,
        fontSize=7.2, leading=9, textColor=_MUTED,
    )
    header_style = ParagraphStyle(
        "ReportHeader", parent=body_style,
        fontName="Helvetica-Bold", textColor=colors.white, fontSize=7.8,
    )

    zone_label = zone if zone else "All zones"
    story = [
        Paragraph("Maintenance Risk Report", title_style),
        Paragraph(
            escape(
                f"Generated {date.today().isoformat()} | Zone: {zone_label} | "
                f"{len(items)} possible or confirmed match(es) | Sorted by risk score"
            ),
            subtitle_style,
        ),
        Spacer(1, 4 * mm),
    ]

    if not items:
        story.append(Paragraph(
            "No possible matches were found for this filter.",
            body_style,
        ))
    else:
        columns = [
            "Asset / device", "Zone", "Possible problem",
            "What to do", "Due by", "Status",
        ]
        table_data = [[Paragraph(column, header_style) for column in columns]]

        for item in items:
            status = "Confirmed" if item["status"] == "confirmed" else "Possible"
            device_text = (
                f"<b>{escape(item['asset_id'])}</b><br/>"
                f"<font color='#5b6b7a'>{escape(item['device_type'])} | "
                f"{escape(item['vendor'])} {escape(item['product'])}<br/>"
                f"{escape(item['model'])} | Firmware {escape(item['firmware'])}</font>"
            )
            cve = f" | {escape(item['cve'])}" if item["cve"] else ""
            problem_text = (
                f"<b>{escape(item['title'])}</b><br/>"
                f"{escape(item['advisory_id'])}{cve}<br/>"
                f"Advisory severity {item['severity']:g} | "
                f"Risk score {_score_text(item['score'])}<br/>"
                f"<font color='#5b6b7a'>{escape(item['firmware_note'])}</font>"
            )
            table_data.append([
                Paragraph(device_text, body_style),
                Paragraph(escape(item["zone"]), body_style),
                Paragraph(problem_text, body_style),
                Paragraph(escape(item["action"]), body_style),
                Paragraph(escape(item["maintenance_window"]), body_style),
                Paragraph(status, body_style),
            ])

        table = Table(
            table_data,
            colWidths=[118, 66, 246, 198, 62, 54],
            repeatRows=1,
        )
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), _NAVY),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), 0.35, _LINE),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, _PALE]),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(table)
        story.append(Spacer(1, 3 * mm))
        story.append(Paragraph(
            "Possible matches need a human check before maintenance work starts. "
            "The risk score is a simplified project model: "
            "severity x criticality x reachability x 2.",
            muted_style,
        ))

    document.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buffer.getvalue()
