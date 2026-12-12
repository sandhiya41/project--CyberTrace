from pathlib import Path
from flask import Blueprint, current_app, g, jsonify, request

from models import AuditLog, Evidence, Investigation, db
from routes.investigation_routes import get_authorized_investigation
from services.audit_service import record_audit
from services.auth_service import token_required
from services.evidence_service import store_evidence_bytes, verify_evidence_integrity

evidence_bp = Blueprint('evidence', __name__, url_prefix='/api')


@evidence_bp.route('/evidence/upload', methods=['POST'])
@token_required
def upload_evidence():
    investigation_id = request.form.get('investigation_id', type=int)
    if not investigation_id:
        return jsonify({'error': 'investigation_id is required.'}), 400

    inv = get_authorized_investigation(investigation_id)
    if not inv:
        return jsonify({'error': 'Investigation not found or access denied.'}), 404

    if 'file' not in request.files:
        return jsonify({'error': 'No file part found in upload request.'}), 400

    uploaded_file = request.files['file']
    if not uploaded_file or not uploaded_file.filename:
        return jsonify({'error': 'Please choose an evidence file to upload.'}), 400

    raw_bytes = uploaded_file.read()
    try:
        evidence = store_evidence_bytes(
            raw_bytes=raw_bytes,
            original_filename=uploaded_file.filename,
            investigation_id=inv.id,
            user_id=g.current_user.id,
            upload_folder=Path(current_app.config['UPLOAD_FOLDER']),
            max_bytes=current_app.config['MAX_CONTENT_LENGTH'],
        )
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400

    return jsonify({
        'message': 'Evidence uploaded and SHA-256 custody hash recorded.',
        'evidence': evidence.to_dict(),
    }), 201


@evidence_bp.route('/evidence', methods=['GET'])
@token_required
def list_evidence():
    inv_id = request.args.get('investigation_id', type=int)
    if inv_id:
        inv = get_authorized_investigation(inv_id)
        if not inv:
            return jsonify({'error': 'Investigation not found or access denied.'}), 404
        items = Evidence.query.filter_by(investigation_id=inv.id).order_by(Evidence.upload_timestamp.desc()).all()
    elif g.current_user.role in ('admin', 'lead_investigator'):
        items = Evidence.query.order_by(Evidence.upload_timestamp.desc()).all()
    else:
        user_inv_ids = [
            i.id for i in Investigation.query.filter_by(created_by=g.current_user.id).all()
        ]
        items = (
            Evidence.query.filter(Evidence.investigation_id.in_(user_inv_ids))
            .order_by(Evidence.upload_timestamp.desc())
            .all()
            if user_inv_ids
            else []
        )

    return jsonify({'evidences': [item.to_dict() for item in items]}), 200


@evidence_bp.route('/evidence/<int:evidence_id>', methods=['GET'])
@token_required
def get_evidence_detail(evidence_id: int):
    ev = db.session.get(Evidence, evidence_id)
    if not ev:
        return jsonify({'error': 'Evidence item not found.'}), 404

    if not get_authorized_investigation(ev.investigation_id):
        return jsonify({'error': 'Access denied to this evidence item.'}), 403

    verified, current_hash = verify_evidence_integrity(
        ev, Path(current_app.config['UPLOAD_FOLDER']), user_id=g.current_user.id
    )

    record_audit(
        action='EVIDENCE_ACCESSED',
        resource_type='evidence',
        resource_id=ev.id,
        user_id=g.current_user.id,
        investigation_id=ev.investigation_id,
        evidence_id=ev.id,
        details=f'Accessed chain-of-custody record for "{ev.original_filename}".',
    )

    custody_logs = (
        AuditLog.query.filter_by(evidence_id=ev.id)
        .order_by(AuditLog.timestamp.desc())
        .all()
    )

    return jsonify({
        'evidence': ev.to_dict(),
        'integrity_check': {
            'verified': verified,
            'recorded_sha256': ev.sha256_hash,
            'current_sha256': current_hash,
        },
        'custody_history': [log.to_dict() for log in custody_logs],
    }), 200
