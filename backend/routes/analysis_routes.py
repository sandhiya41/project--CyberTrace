from pathlib import Path
from flask import Blueprint, current_app, g, jsonify

from models import AttackTimeline, Evidence, SecurityEvent, ThreatDetection, db
from reconstruction.attack_reconstructor import build_attack_graph
from routes.investigation_routes import get_authorized_investigation
from services.analysis_pipeline import run_evidence_analysis
from services.auth_service import token_required

analysis_bp = Blueprint('analysis', __name__, url_prefix='/api')


@analysis_bp.route('/analyze/<int:evidence_id>', methods=['POST'])
@token_required
def analyze_evidence(evidence_id: int):
    ev = db.session.get(Evidence, evidence_id)
    if not ev:
        return jsonify({'error': 'Evidence item not found.'}), 404

    if not get_authorized_investigation(ev.investigation_id):
        return jsonify({'error': 'Access denied to analyze this evidence.'}), 403

    try:
        result = run_evidence_analysis(
            evidence=ev,
            upload_folder=Path(current_app.config['UPLOAD_FOLDER']),
            user_id=g.current_user.id,
        )
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400

    return jsonify({
        'message': 'Forensic analysis and attack reconstruction completed.',
        **result,
    }), 200


@analysis_bp.route('/analysis/<int:investigation_id>', methods=['GET'])
@token_required
def get_investigation_analysis(investigation_id: int):
    inv = get_authorized_investigation(investigation_id)
    if not inv:
        return jsonify({'error': 'Investigation not found or access denied.'}), 404

    detections = (
        ThreatDetection.query.filter_by(investigation_id=inv.id)
        .order_by(ThreatDetection.timestamp.asc())
        .all()
    )
    events = (
        SecurityEvent.query.filter_by(investigation_id=inv.id)
        .order_by(SecurityEvent.timestamp.asc())
        .limit(300)
        .all()
    )

    return jsonify({
        'investigation': inv.to_dict(),
        'detections': [d.to_dict() for d in detections],
        'events': [e.to_dict() for e in events],
    }), 200


@analysis_bp.route('/timeline/<int:investigation_id>', methods=['GET'])
@token_required
def get_timeline(investigation_id: int):
    inv = get_authorized_investigation(investigation_id)
    if not inv:
        return jsonify({'error': 'Investigation not found or access denied.'}), 404

    items = (
        AttackTimeline.query.filter_by(investigation_id=inv.id)
        .order_by(AttackTimeline.step_order.asc())
        .all()
    )
    return jsonify({
        'investigation_id': inv.id,
        'timeline': [t.to_dict() for t in items],
    }), 200


@analysis_bp.route('/attack-graph/<int:investigation_id>', methods=['GET'])
@token_required
def get_attack_graph(investigation_id: int):
    inv = get_authorized_investigation(investigation_id)
    if not inv:
        return jsonify({'error': 'Investigation not found or access denied.'}), 404

    graph = build_attack_graph(inv.id)
    return jsonify(graph), 200
