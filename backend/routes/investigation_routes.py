from collections import defaultdict
from pathlib import Path
from flask import Blueprint, current_app, g, jsonify, request

from models import (
    AuditLog,
    Evidence,
    Investigation,
    SecurityEvent,
    ThreatDetection,
    db,
)
from services.analysis_pipeline import run_evidence_analysis
from services.audit_service import record_audit
from services.auth_service import token_required
from services.evidence_service import store_evidence_bytes

investigation_bp = Blueprint('investigations', __name__, url_prefix='/api')


def get_authorized_investigation(investigation_id: int) -> Investigation | None:
    inv = db.session.get(Investigation, investigation_id)
    if not inv:
        return None
    if g.current_user.role in ('admin', 'lead_investigator') or inv.created_by == g.current_user.id:
        return inv
    return None


@investigation_bp.route('/dashboard/stats', methods=['GET'])
@token_required
def dashboard_stats():
    if g.current_user.role in ('admin', 'lead_investigator'):
        investigations = Investigation.query.order_by(Investigation.updated_at.desc()).all()
    else:
        investigations = (
            Investigation.query.filter_by(created_by=g.current_user.id)
            .order_by(Investigation.updated_at.desc())
            .all()
        )

    inv_ids = [inv.id for inv in investigations]
    if inv_ids:
        evidences = Evidence.query.filter(Evidence.investigation_id.in_(inv_ids)).all()
        detections = ThreatDetection.query.filter(ThreatDetection.investigation_id.in_(inv_ids)).all()
    else:
        evidences = []
        detections = []

    severity_dist = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}
    hourly_buckets = defaultdict(int)
    category_counts = defaultdict(int)

    for det in detections:
        sev = det.threat_severity if det.threat_severity in severity_dist else 'medium'
        severity_dist[sev] += 1
        category_counts[det.event_category] += 1
        if det.timestamp:
            bucket = det.timestamp.strftime('%Y-%m-%d %H:00')
            hourly_buckets[bucket] += 1

    timeline_series = [
        {'time': k, 'events': hourly_buckets[k]}
        for k in sorted(hourly_buckets.keys())
    ]

    return jsonify({
        'summary': {
            'total_investigations': len(investigations),
            'total_evidence': len(evidences),
            'suspicious_events': len(detections),
            'critical_alerts': severity_dist['critical'],
        },
        'severity_distribution': [
            {'name': 'Critical', 'value': severity_dist['critical'], 'key': 'critical'},
            {'name': 'High', 'value': severity_dist['high'], 'key': 'high'},
            {'name': 'Medium', 'value': severity_dist['medium'], 'key': 'medium'},
            {'name': 'Low', 'value': severity_dist['low'], 'key': 'low'},
        ],
        'activity_timeline': timeline_series,
        'top_categories': [
            {'category': cat, 'count': cnt}
            for cat, cnt in sorted(category_counts.items(), key=lambda x: x[1], reverse=True)[:6]
        ],
        'recent_investigations': [inv.to_dict() for inv in investigations[:6]],
    }), 200


@investigation_bp.route('/investigations', methods=['GET'])
@token_required
def list_investigations():
    if g.current_user.role in ('admin', 'lead_investigator'):
        items = Investigation.query.order_by(Investigation.updated_at.desc()).all()
    else:
        items = (
            Investigation.query.filter_by(created_by=g.current_user.id)
            .order_by(Investigation.updated_at.desc())
            .all()
        )
    return jsonify({'investigations': [inv.to_dict() for inv in items]}), 200


@investigation_bp.route('/investigations', methods=['POST'])
@token_required
def create_investigation():
    data = request.get_json(silent=True) or {}
    title = (data.get('title') or '').strip()
    description = (data.get('description') or '').strip()

    if len(title) < 3 or len(title) > 200:
        return jsonify({'error': 'Investigation title must be between 3 and 200 characters.'}), 400

    inv = Investigation(
        title=title,
        description=description,
        status='open',
        severity='low',
        is_demo=False,
        created_by=g.current_user.id,
    )
    db.session.add(inv)
    db.session.commit()

    record_audit(
        action='INVESTIGATION_CREATED',
        resource_type='investigation',
        resource_id=inv.id,
        user_id=g.current_user.id,
        investigation_id=inv.id,
        details=f'Created new investigation "{inv.title}".',
    )

    return jsonify({'investigation': inv.to_dict()}), 201


@investigation_bp.route('/investigations/<int:investigation_id>', methods=['GET'])
@token_required
def get_investigation(investigation_id: int):
    inv = get_authorized_investigation(investigation_id)
    if not inv:
        return jsonify({'error': 'Investigation not found or access denied.'}), 404

    evidences = Evidence.query.filter_by(investigation_id=inv.id).order_by(Evidence.upload_timestamp.desc()).all()
    detections = ThreatDetection.query.filter_by(investigation_id=inv.id).order_by(ThreatDetection.timestamp.asc()).all()
    events_count = SecurityEvent.query.filter_by(investigation_id=inv.id).count()

    record_audit(
        action='INVESTIGATION_VIEWED',
        resource_type='investigation',
        resource_id=inv.id,
        user_id=g.current_user.id,
        investigation_id=inv.id,
        details=f'Viewed investigation INV-{inv.id}.',
    )

    return jsonify({
        'investigation': inv.to_dict(),
        'evidences': [e.to_dict() for e in evidences],
        'detections': [d.to_dict() for d in detections],
        'parsed_events_count': events_count,
    }), 200


@investigation_bp.route('/investigations/demo', methods=['POST'])
@token_required
def create_demo_investigation():
    """Provision a complete synthetic demonstration investigation with real analysis & reconstruction."""
    data = request.get_json(silent=True) or {}
    dataset_choice = (data.get('dataset') or 'ssh').strip().lower()

    dataset_map = {
        'ssh': (
            'demo_ssh_auth.log',
            '[SYNTHETIC DEMO] SSH Brute-Force & Database Exfiltration Case',
            'Synthetic demonstration dataset simulating SSH credential brute-force, off-hours compromise of svc_backup, privilege escalation, sensitive file access, and potential data exfiltration.',
        ),
        'cloud': (
            'demo_cloud_audit.csv',
            '[SYNTHETIC DEMO] Cloud IAM Role Escalation & Payroll Export',
            'Synthetic demonstration dataset simulating IAM authentication failures, role escalation to GlobalAdministrator, and anomalous outbound upload.',
        ),
        'endpoint': (
            'demo_endpoint_events.json',
            '[SYNTHETIC DEMO] RDP Compromise & Encoded PowerShell Incident',
            'Synthetic demonstration dataset simulating RDP brute-force, encoded PowerShell local administrator addition, credential vault access, and outbound C2 transfer.',
        ),
    }

    filename, title, desc = dataset_map.get(dataset_choice, dataset_map['ssh'])
    dataset_path = Path(current_app.config['DATASETS_FOLDER']) / filename
    if not dataset_path.exists():
        return jsonify({'error': f'Synthetic dataset "{filename}" not found.'}), 404

    inv = Investigation(
        title=title,
        description=desc,
        status='analyzing',
        severity='low',
        is_demo=True,
        created_by=g.current_user.id,
    )
    db.session.add(inv)
    db.session.commit()

    raw_bytes = dataset_path.read_bytes()
    evidence = store_evidence_bytes(
        raw_bytes=raw_bytes,
        original_filename=filename,
        investigation_id=inv.id,
        user_id=g.current_user.id,
        upload_folder=Path(current_app.config['UPLOAD_FOLDER']),
        max_bytes=current_app.config['MAX_CONTENT_LENGTH'],
        is_synthetic=True,
    )

    analysis_result = run_evidence_analysis(
        evidence=evidence,
        upload_folder=Path(current_app.config['UPLOAD_FOLDER']),
        user_id=g.current_user.id,
    )

    record_audit(
        action='DEMO_INVESTIGATION_CREATED',
        resource_type='investigation',
        resource_id=inv.id,
        user_id=g.current_user.id,
        investigation_id=inv.id,
        evidence_id=evidence.id,
        details=f'Loaded synthetic demonstration dataset "{filename}".',
    )

    return jsonify({
        'message': 'Synthetic demonstration investigation created and analyzed.',
        'investigation': inv.to_dict(),
        'analysis': analysis_result,
    }), 201


@investigation_bp.route('/audit-logs', methods=['GET'])
@token_required
def list_audit_logs():
    inv_id = request.args.get('investigation_id', type=int)
    ev_id = request.args.get('evidence_id', type=int)

    query = AuditLog.query
    if inv_id:
        if not get_authorized_investigation(inv_id):
            return jsonify({'error': 'Investigation not found or access denied.'}), 404
        query = query.filter_by(investigation_id=inv_id)
    elif g.current_user.role not in ('admin', 'lead_investigator'):
        user_inv_ids = [
            i.id for i in Investigation.query.filter_by(created_by=g.current_user.id).all()
        ]
        query = query.filter(
            (AuditLog.user_id == g.current_user.id) | (AuditLog.investigation_id.in_(user_inv_ids))
        )

    if ev_id:
        query = query.filter_by(evidence_id=ev_id)

    logs = query.order_by(AuditLog.timestamp.desc()).limit(100).all()
    return jsonify({'audit_logs': [log.to_dict() for log in logs]}), 200
