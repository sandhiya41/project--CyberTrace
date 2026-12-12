from datetime import datetime, timezone
from pathlib import Path
import json

from models import Evidence, Investigation, SecurityEvent, ThreatDetection, db
from services.audit_service import record_audit
from services.evidence_service import verify_evidence_integrity
from services.log_parser import parse_evidence_file
from detection.threat_detector import analyze_evidence_events
from reconstruction.attack_reconstructor import rebuild_investigation_timeline

SEVERITY_RANK = {'low': 1, 'medium': 2, 'high': 3, 'critical': 4}


def run_evidence_analysis(evidence: Evidence, upload_folder: Path, user_id: int) -> dict:
    """Verify integrity, parse logs, detect threats, and rebuild attack timeline."""
    file_path = upload_folder / evidence.stored_filename
    verified, current_hash = verify_evidence_integrity(evidence, upload_folder, user_id=user_id)
    if not verified:
        evidence.analysis_status = 'failed'
        db.session.commit()
        raise ValueError(
            f'Evidence integrity verification failed (hash mismatch or missing file: {current_hash}).'
        )

    evidence.analysis_status = 'analyzing'
    db.session.commit()

    # Clear prior parsed artifacts for this evidence item so re-analysis is idempotent
    ThreatDetection.query.filter_by(evidence_id=evidence.id).delete()
    SecurityEvent.query.filter_by(evidence_id=evidence.id).delete()
    db.session.flush()

    parsed_events = parse_evidence_file(file_path, evidence.file_type)
    event_models: list[SecurityEvent] = []
    for item in parsed_events:
        ev = SecurityEvent(
            investigation_id=evidence.investigation_id,
            evidence_id=evidence.id,
            timestamp=item['timestamp'],
            source_ip=item['source_ip'],
            username=item['username'],
            target_system=item['target_system'],
            event_type=item['event_type'],
            status=item['status'],
            resource=item['resource'],
            bytes_transferred=item['bytes_transferred'],
            raw_line=item['raw_line'],
            line_number=item['line_number'],
            parsed_metadata_json=json.dumps(item['parsed_metadata']),
        )
        db.session.add(ev)
        event_models.append(ev)

    db.session.flush()  # Assign primary keys to SecurityEvent rows

    detections = analyze_evidence_events(evidence, event_models)
    for det in detections:
        db.session.add(det)

    evidence.analysis_status = 'completed'
    evidence.analysis_timestamp = datetime.now(timezone.utc)

    # Update parent investigation severity based on highest detection across all its evidence
    db.session.flush()
    all_detections = ThreatDetection.query.filter_by(investigation_id=evidence.investigation_id).all()
    highest_sev = 'low'
    for d in all_detections:
        if SEVERITY_RANK.get(d.threat_severity, 1) > SEVERITY_RANK.get(highest_sev, 1):
            highest_sev = d.threat_severity

    investigation = db.session.get(Investigation, evidence.investigation_id)
    if investigation:
        investigation.severity = highest_sev
        investigation.status = 'completed'

    db.session.commit()

    timeline = rebuild_investigation_timeline(evidence.investigation_id)

    record_audit(
        action='EVIDENCE_ANALYZED',
        resource_type='evidence',
        resource_id=evidence.id,
        user_id=user_id,
        investigation_id=evidence.investigation_id,
        evidence_id=evidence.id,
        details=(
            f'Parsed {len(event_models)} security events, flagged {len(detections)} suspicious detections, '
            f'and reconstructed {len(timeline)} timeline steps.'
        ),
    )

    return {
        'evidence': evidence.to_dict(),
        'events_parsed': len(event_models),
        'detections_found': len(detections),
        'timeline_steps': len(timeline),
    }
