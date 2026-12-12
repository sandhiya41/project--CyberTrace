from datetime import datetime, timezone
from pathlib import Path
from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from models import AttackTimeline, Evidence, Investigation, InvestigationReport, ThreatDetection, db
from services.assistant_service import answer_investigation_question
from services.audit_service import record_audit
from services.evidence_service import compute_sha256_file


def generate_forensic_pdf(
    investigation: Investigation,
    user_id: int,
    reports_folder: Path,
) -> InvestigationReport:
    reports_folder.mkdir(parents=True, exist_ok=True)
    ts_slug = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')
    filename = f'CyberTrace_Report_INV-{investigation.id}_{ts_slug}.pdf'
    output_path = reports_folder / filename

    evidences = Evidence.query.filter_by(investigation_id=investigation.id).all()
    detections = (
        ThreatDetection.query.filter_by(investigation_id=investigation.id)
        .order_by(ThreatDetection.timestamp.asc())
        .all()
    )
    timeline = (
        AttackTimeline.query.filter_by(investigation_id=investigation.id)
        .order_by(AttackTimeline.step_order.asc())
        .all()
    )

    ai_summary_resp = answer_investigation_question(
        investigation, 'Provide an executive summary of what happened in this investigation.'
    )
    summary_text = ai_summary_resp['answer']

    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=LETTER,
        leftMargin=0.65 * inch,
        rightMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        'CyberTitle',
        parent=styles['Title'],
        fontSize=19,
        textColor=colors.HexColor('#0e7490'),
        spaceAfter=6,
    )
    heading_style = ParagraphStyle(
        'CyberHeading',
        parent=styles['Heading2'],
        fontSize=12,
        textColor=colors.HexColor('#0f172a'),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        'CyberBody',
        parent=styles['Normal'],
        fontSize=9,
        leading=13,
        textColor=colors.HexColor('#1e293b'),
    )
    small_mono = ParagraphStyle(
        'CyberMono',
        parent=styles['Normal'],
        fontName='Courier',
        fontSize=7.5,
        leading=10,
        textColor=colors.HexColor('#334155'),
    )

    elements = []
    elements.append(Paragraph('CyberTrace Digital Forensics Investigation Report', title_style))
    elements.append(
        Paragraph(
            f'<b>Investigation ID:</b> INV-{investigation.id} &nbsp;|&nbsp; '
            f'<b>Title:</b> {investigation.title} &nbsp;|&nbsp; '
            f'<b>Overall Severity:</b> {investigation.severity.upper()} &nbsp;|&nbsp; '
            f'<b>Generated:</b> {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}',
            body_style,
        )
    )
    if investigation.is_demo:
        elements.append(Spacer(1, 4))
        elements.append(
            Paragraph(
                '<b>NOTICE:</b> This report was generated from SYNTHETIC DEMONSTRATION DATA for educational/testing purposes.',
                body_style,
            )
        )
    elements.append(Spacer(1, 10))

    # Section 1: AI-Assisted Summary
    elements.append(Paragraph('1. AI-Assisted Executive Summary', heading_style))
    clean_summary = summary_text.replace('**', '').replace('`', '').replace('\n', '<br/>')
    elements.append(Paragraph(clean_summary, body_style))

    # Section 2: Evidence & SHA-256 Integrity
    elements.append(Paragraph('2. Digital Evidence & SHA-256 Chain of Custody', heading_style))
    if evidences:
        ev_rows = [['ID', 'Filename', 'Type', 'Size (B)', 'Integrity', 'SHA-256 Hash']]
        for ev in evidences:
            ev_rows.append([
                f'EV-{ev.id}',
                Paragraph(ev.original_filename, body_style),
                ev.file_type.upper(),
                str(ev.file_size),
                'VERIFIED' if ev.integrity_verified else 'FAILED',
                Paragraph(ev.sha256_hash, small_mono),
            ])
        ev_table = Table(ev_rows, colWidths=[0.55 * inch, 1.65 * inch, 0.55 * inch, 0.65 * inch, 0.8 * inch, 2.9 * inch])
        ev_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0f172a')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTSIZE', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 0.4, colors.HexColor('#cbd5e1')),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8fafc')]),
        ]))
        elements.append(ev_table)
    else:
        elements.append(Paragraph('No evidence files attached to this investigation.', body_style))

    # Section 3: Threat Detections
    elements.append(Paragraph('3. Detected Suspicious Events', heading_style))
    if detections:
        det_rows = [['Timestamp (UTC)', 'Severity', 'Category', 'Source IP / User', 'Description']]
        for d in detections[:30]:
            det_rows.append([
                d.timestamp.strftime('%Y-%m-%d %H:%M:%S'),
                d.threat_severity.upper(),
                Paragraph(d.event_category, body_style),
                Paragraph(f'{d.source_ip or "-"} / {d.username or "-"}', body_style),
                Paragraph(d.description, body_style),
            ])
        det_table = Table(det_rows, colWidths=[1.15 * inch, 0.7 * inch, 1.45 * inch, 1.2 * inch, 2.6 * inch])
        det_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0f172a')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTSIZE', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 0.4, colors.HexColor('#cbd5e1')),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8fafc')]),
        ]))
        elements.append(det_table)
    else:
        elements.append(Paragraph('No suspicious events were detected.', body_style))

    # Section 4: Attack Reconstruction Timeline
    elements.append(Paragraph('4. Cyberattack Reconstruction Timeline', heading_style))
    if timeline:
        tl_rows = [['Step', 'Type', 'Confidence', 'Stage', 'Details']]
        for t in timeline[:25]:
            tl_rows.append([
                str(t.step_order),
                t.observation_type.upper(),
                t.confidence_level.upper(),
                Paragraph(t.stage_name, body_style),
                Paragraph(f'{t.event_description} ({t.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")})', body_style),
            ])
        tl_table = Table(tl_rows, colWidths=[0.45 * inch, 0.85 * inch, 0.85 * inch, 1.65 * inch, 3.3 * inch])
        tl_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0f172a')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTSIZE', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 0.4, colors.HexColor('#cbd5e1')),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8fafc')]),
        ]))
        elements.append(tl_table)
    else:
        elements.append(Paragraph('No attack reconstruction steps available.', body_style))

    # Section 5: Limitations, Confidence, and Recommendations
    elements.append(Paragraph('5. Limitations, Confidence & Recommendations', heading_style))
    elements.append(
        Paragraph(
            '<b>Limitations & Confidence:</b> Automated detections identify suspicious indicators based on '
            'rule-based heuristics, TF-IDF NLP keyword patterns, and Scikit-learn Isolation Forest anomaly scoring. '
            'Observed events are directly backed by unmodified log lines; inferred stages represent analytical '
            'correlations and require human investigator corroboration before formal attribution.<br/><br/>'
            '<b>Recommendations:</b><br/>'
            '• Isolate or monitor flagged external source IPs and review firewall/NetFlow egress logs.<br/>'
            '• Reset credentials and audit privilege assignments for impacted user/service accounts.<br/>'
            '• Preserve host memory, EDR telemetry, and immutable offsite logs for full root-cause verification.',
            body_style,
        )
    )

    doc.build(elements)

    report_hash = compute_sha256_file(output_path)
    report_record = InvestigationReport(
        investigation_id=investigation.id,
        generated_by=user_id,
        report_filename=filename,
        report_path=str(output_path),
        summary_text=summary_text[:2000],
        sha256_hash=report_hash,
    )
    db.session.add(report_record)
    db.session.commit()

    record_audit(
        action='REPORT_GENERATED',
        resource_type='report',
        resource_id=report_record.id,
        user_id=user_id,
        investigation_id=investigation.id,
        details=f'Generated PDF forensic report "{filename}" (SHA-256: {report_hash}).',
    )
    return report_record
