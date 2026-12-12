from flask import request
from models import AuditLog, db


def record_audit(
    action: str,
    resource_type: str,
    resource_id=None,
    user_id=None,
    investigation_id=None,
    evidence_id=None,
    details: str = '',
    commit: bool = True,
):
    """Record an immutable forensic audit trail entry."""
    ip_address = None
    try:
        if request:
            ip_address = request.headers.get('X-Forwarded-For', request.remote_addr)
    except RuntimeError:
        ip_address = 'local'

    entry = AuditLog(
        user_id=user_id,
        investigation_id=investigation_id,
        evidence_id=evidence_id,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        details=details,
        ip_address=ip_address,
    )
    db.session.add(entry)
    if commit:
        db.session.commit()
    return entry
