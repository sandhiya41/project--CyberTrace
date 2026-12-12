from flask import Blueprint, g, jsonify, request

from routes.investigation_routes import get_authorized_investigation
from services.assistant_service import answer_investigation_question
from services.audit_service import record_audit
from services.auth_service import token_required

assistant_bp = Blueprint('assistant', __name__, url_prefix='/api')


@assistant_bp.route('/assistant/chat', methods=['POST'])
@token_required
def chat_assistant():
    data = request.get_json(silent=True) or {}
    investigation_id = data.get('investigation_id')
    question = (data.get('question') or data.get('message') or '').strip()

    if not investigation_id:
        return jsonify({'error': 'investigation_id is required.'}), 400

    if not question or len(question) > 1500:
        return jsonify({'error': 'Question must be between 1 and 1500 characters.'}), 400

    inv = get_authorized_investigation(int(investigation_id))
    if not inv:
        return jsonify({'error': 'Investigation not found or access denied.'}), 404

    response = answer_investigation_question(inv, question)

    record_audit(
        action='AI_ASSISTANT_QUERIED',
        resource_type='investigation',
        resource_id=inv.id,
        user_id=g.current_user.id,
        investigation_id=inv.id,
        details=f'Queried CyberTrace AI ({response["mode"]}): "{question[:120]}"',
    )

    return jsonify(response), 200
