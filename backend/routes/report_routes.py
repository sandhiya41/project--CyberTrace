from pathlib import Path
from flask import Blueprint, current_app, g, jsonify, request, send_file

from models import InvestigationReport, db
from reports.pdf_generator import generate_forensic_pdf
from routes.investigation_routes import get_authorized_investigation
from services.audit_service import record_audit
from services.auth_service import token_required

report_bp = Blueprint('reports', __name__, url_prefix='/api')


@report_bp.route('/reports', methods=['GET'])
@token_required
def list_reports():
    inv_id = request.args.get('investigation_id', type=int)
    if not inv_id:
        return jsonify({'error': 'investigation_id query parameter is required.'}), 400
    if not get_authorized_investigation(inv_id):
        return jsonify({'error': 'Investigation not found or access denied.'}), 404

    items = (
        InvestigationReport.query.filter_by(investigation_id=inv_id)
        .order_by(InvestigationReport.created_at.desc())
        .all()
    )
    return jsonify({'reports': [r.to_dict() for r in items]}), 200


@report_bp.route('/reports/generate', methods=['POST'])
@token_required
def generate_report():
    data = request.get_json(silent=True) or {}
    investigation_id = data.get('investigation_id')
    if not investigation_id:
        return jsonify({'error': 'investigation_id is required.'}), 400

    inv = get_authorized_investigation(int(investigation_id))
    if not inv:
        return jsonify({'error': 'Investigation not found or access denied.'}), 404

    report = generate_forensic_pdf(
        investigation=inv,
        user_id=g.current_user.id,
        reports_folder=Path(current_app.config['REPORTS_FOLDER']),
    )

    return jsonify({
        'message': 'Forensic PDF report generated successfully.',
        'report': report.to_dict(),
    }), 201


@report_bp.route('/reports/<int:report_id>', methods=['GET'])
@token_required
def get_report(report_id: int):
    report = db.session.get(InvestigationReport, report_id)
    if not report:
        return jsonify({'error': 'Report not found.'}), 404

    if not get_authorized_investigation(report.investigation_id):
        return jsonify({'error': 'Access denied to this report.'}), 403

    if request.args.get('meta') == 'true':
        return jsonify({'report': report.to_dict()}), 200

    pdf_path = Path(report.report_path)
    if not pdf_path.exists():
        return jsonify({'error': 'Report PDF file is missing on disk.'}), 404

    record_audit(
        action='REPORT_DOWNLOADED',
        resource_type='report',
        resource_id=report.id,
        user_id=g.current_user.id,
        investigation_id=report.investigation_id,
        details=f'Downloaded forensic PDF report "{report.report_filename}".',
    )

    return send_file(
        pdf_path,
        mimetype='application/pdf',
        as_attachment=True,
        download_name=report.report_filename,
    )
