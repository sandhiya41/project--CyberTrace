import re
from flask import Blueprint, g, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash

from models import RevokedToken, User, db
from services.audit_service import record_audit
from services.auth_service import create_access_token, token_required

auth_bp = Blueprint('auth', __name__, url_prefix='/api')

USERNAME_RE = re.compile(r'^[a-zA-Z0-9_-]{3,40}$')
EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')


@auth_bp.route('/register', methods=['POST'])
def register():
    data = request.get_json(silent=True) or {}
    username = (data.get('username') or '').strip()
    email = (data.get('email') or '').strip().lower()
    password = data.get('password') or ''
    requested_role = (data.get('role') or 'analyst').strip().lower()

    if not USERNAME_RE.match(username):
        return jsonify({
            'error': 'Username must be 3-40 characters using letters, numbers, underscores, or hyphens.'
        }), 400

    if not EMAIL_RE.match(email) or len(email) > 120:
        return jsonify({'error': 'Please provide a valid email address.'}), 400

    if len(password) < 8:
        return jsonify({'error': 'Password must be at least 8 characters long.'}), 400

    # Restrict self-registration roles to analyst or lead_investigator
    role = requested_role if requested_role in {'analyst', 'lead_investigator'} else 'analyst'

    if User.query.filter((User.username == username) | (User.email == email)).first():
        return jsonify({'error': 'Username or email is already registered.'}), 409

    user = User(
        username=username,
        email=email,
        password_hash=generate_password_hash(password),
        role=role,
    )
    db.session.add(user)
    db.session.commit()

    record_audit(
        action='USER_REGISTERED',
        resource_type='user',
        resource_id=user.id,
        user_id=user.id,
        details=f'Registered investigator account "{user.username}" with role "{user.role}".',
    )

    token, _ = create_access_token(user)
    return jsonify({
        'message': 'Registration successful.',
        'token': token,
        'user': user.to_dict(),
    }), 201


@auth_bp.route('/login', methods=['POST'])
def login():
    data = request.get_json(silent=True) or {}
    identifier = (data.get('username') or data.get('email') or '').strip()
    password = data.get('password') or ''

    if not identifier or not password:
        return jsonify({'error': 'Username/email and password are required.'}), 400

    user = User.query.filter(
        (User.username == identifier) | (User.email == identifier.lower())
    ).first()

    if not user or not check_password_hash(user.password_hash, password):
        record_audit(
            action='LOGIN_FAILED',
            resource_type='auth',
            details=f'Failed authentication attempt for identifier "{identifier[:64]}".',
        )
        return jsonify({'error': 'Invalid credentials.'}), 401

    token, _ = create_access_token(user)
    record_audit(
        action='USER_LOGIN',
        resource_type='auth',
        resource_id=user.id,
        user_id=user.id,
        details=f'Investigator "{user.username}" authenticated successfully.',
    )

    return jsonify({
        'message': 'Login successful.',
        'token': token,
        'user': user.to_dict(),
    }), 200


@auth_bp.route('/logout', methods=['POST'])
@token_required
def logout():
    jti = getattr(g, 'token_jti', None)
    if jti and not RevokedToken.query.filter_by(jti=jti).first():
        db.session.add(RevokedToken(jti=jti))
        db.session.commit()

    record_audit(
        action='USER_LOGOUT',
        resource_type='auth',
        resource_id=g.current_user.id,
        user_id=g.current_user.id,
        details=f'Investigator "{g.current_user.username}" logged out and revoked session token.',
    )
    return jsonify({'message': 'Logged out successfully.'}), 200


@auth_bp.route('/me', methods=['GET'])
@token_required
def me():
    return jsonify({'user': g.current_user.to_dict()}), 200
