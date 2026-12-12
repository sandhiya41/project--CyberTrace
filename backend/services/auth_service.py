from datetime import datetime, timedelta, timezone
from functools import wraps
import uuid
from flask import current_app, g, jsonify, request
import jwt

from models import RevokedToken, User, db


def create_access_token(user: User) -> tuple[str, str]:
    now = datetime.now(timezone.utc)
    jti = str(uuid.uuid4())
    exp = now + timedelta(hours=current_app.config['JWT_EXPIRATION_HOURS'])
    payload = {
        'sub': str(user.id),
        'username': user.username,
        'role': user.role,
        'jti': jti,
        'iat': now,
        'exp': exp,
    }
    token = jwt.encode(payload, current_app.config['JWT_SECRET_KEY'], algorithm='HS256')
    return token, jti


def decode_access_token(token: str) -> dict:
    return jwt.decode(
        token,
        current_app.config['JWT_SECRET_KEY'],
        algorithms=['HS256'],
    )


def _extract_bearer_token() -> str | None:
    auth_header = request.headers.get('Authorization', '')
    if auth_header.startswith('Bearer '):
        return auth_header[7:].strip()
    return None


def token_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        token = _extract_bearer_token()
        if not token:
            return jsonify({'error': 'Authentication token is required.'}), 401

        try:
            payload = decode_access_token(token)
        except jwt.ExpiredSignatureError:
            return jsonify({'error': 'Session expired. Please log in again.'}), 401
        except jwt.InvalidTokenError:
            return jsonify({'error': 'Invalid authentication token.'}), 401

        jti = payload.get('jti')
        if jti and RevokedToken.query.filter_by(jti=jti).first():
            return jsonify({'error': 'Token has been revoked. Please log in again.'}), 401

        user = db.session.get(User, int(payload['sub']))
        if not user:
            return jsonify({'error': 'User account not found.'}), 401

        g.current_user = user
        g.token_jti = jti
        return fn(*args, **kwargs)

    return wrapper


def roles_required(*allowed_roles):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = getattr(g, 'current_user', None)
            if not user or user.role not in allowed_roles:
                return jsonify({'error': 'Insufficient role permissions for this action.'}), 403
            return fn(*args, **kwargs)

        return wrapper

    return decorator
