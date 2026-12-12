from datetime import datetime, timezone
import json
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def utcnow():
    return datetime.now(timezone.utc)


def to_iso(dt):
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


class User(db.Model):
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(32), nullable=False, default='analyst')
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)

    investigations = db.relationship('Investigation', backref='creator', lazy=True)
    evidences = db.relationship('Evidence', backref='uploader', lazy=True)

    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'email': self.email,
            'role': self.role,
            'created_at': to_iso(self.created_at),
        }


class RevokedToken(db.Model):
    __tablename__ = 'revoked_tokens'

    id = db.Column(db.Integer, primary_key=True)
    jti = db.Column(db.String(128), unique=True, nullable=False, index=True)
    revoked_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)


class Investigation(db.Model):
    __tablename__ = 'investigations'

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, default='')
    status = db.Column(db.String(32), nullable=False, default='open')
    severity = db.Column(db.String(32), nullable=False, default='low')
    is_demo = db.Column(db.Boolean, nullable=False, default=False)
    created_by = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = db.Column(db.DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    evidences = db.relationship('Evidence', backref='investigation', cascade='all, delete-orphan', lazy=True)
    security_events = db.relationship('SecurityEvent', backref='investigation', cascade='all, delete-orphan', lazy=True)
    threat_detections = db.relationship('ThreatDetection', backref='investigation', cascade='all, delete-orphan', lazy=True)
    timeline_items = db.relationship('AttackTimeline', backref='investigation', cascade='all, delete-orphan', lazy=True)
    reports = db.relationship('InvestigationReport', backref='investigation', cascade='all, delete-orphan', lazy=True)

    def to_dict(self, include_counts=True):
        data = {
            'id': self.id,
            'title': self.title,
            'description': self.description,
            'status': self.status,
            'severity': self.severity,
            'is_demo': self.is_demo,
            'created_by': self.created_by,
            'creator_username': self.creator.username if self.creator else None,
            'created_at': to_iso(self.created_at),
            'updated_at': to_iso(self.updated_at),
        }
        if include_counts:
            data['evidence_count'] = len(self.evidences)
            data['event_count'] = len(self.security_events)
            data['detection_count'] = len(self.threat_detections)
            data['critical_count'] = sum(
                1 for d in self.threat_detections if d.threat_severity == 'critical'
            )
            data['timeline_count'] = len(self.timeline_items)
        return data


class Evidence(db.Model):
    __tablename__ = 'evidence'

    id = db.Column(db.Integer, primary_key=True)
    investigation_id = db.Column(db.Integer, db.ForeignKey('investigations.id'), nullable=False, index=True)
    uploaded_by = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    original_filename = db.Column(db.String(255), nullable=False)
    stored_filename = db.Column(db.String(255), nullable=False, unique=True)
    file_type = db.Column(db.String(20), nullable=False)
    file_size = db.Column(db.Integer, nullable=False)
    sha256_hash = db.Column(db.String(64), nullable=False, index=True)
    analysis_status = db.Column(db.String(32), nullable=False, default='pending')
    integrity_verified = db.Column(db.Boolean, nullable=False, default=True)
    is_synthetic = db.Column(db.Boolean, nullable=False, default=False)
    metadata_json = db.Column(db.Text, default='{}')
    upload_timestamp = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    analysis_timestamp = db.Column(db.DateTime(timezone=True), nullable=True)

    security_events = db.relationship('SecurityEvent', backref='evidence', cascade='all, delete-orphan', lazy=True)
    threat_detections = db.relationship('ThreatDetection', backref='evidence', cascade='all, delete-orphan', lazy=True)

    def to_dict(self):
        try:
            metadata = json.loads(self.metadata_json or '{}')
        except json.JSONDecodeError:
            metadata = {}
        return {
            'id': self.id,
            'investigation_id': self.investigation_id,
            'uploaded_by': self.uploaded_by,
            'uploaded_by_username': self.uploader.username if self.uploader else None,
            'original_filename': self.original_filename,
            'file_type': self.file_type,
            'file_size': self.file_size,
            'sha256_hash': self.sha256_hash,
            'analysis_status': self.analysis_status,
            'integrity_verified': self.integrity_verified,
            'is_synthetic': self.is_synthetic,
            'metadata': metadata,
            'upload_timestamp': to_iso(self.upload_timestamp),
            'analysis_timestamp': to_iso(self.analysis_timestamp),
            'event_count': len(self.security_events),
            'detection_count': len(self.threat_detections),
        }


class SecurityEvent(db.Model):
    __tablename__ = 'security_events'

    id = db.Column(db.Integer, primary_key=True)
    investigation_id = db.Column(db.Integer, db.ForeignKey('investigations.id'), nullable=False, index=True)
    evidence_id = db.Column(db.Integer, db.ForeignKey('evidence.id'), nullable=False, index=True)
    timestamp = db.Column(db.DateTime(timezone=True), nullable=False, index=True)
    source_ip = db.Column(db.String(64), nullable=True, index=True)
    username = db.Column(db.String(128), nullable=True, index=True)
    target_system = db.Column(db.String(128), nullable=True)
    event_type = db.Column(db.String(64), nullable=False, index=True)
    status = db.Column(db.String(32), nullable=True)
    resource = db.Column(db.String(255), nullable=True)
    bytes_transferred = db.Column(db.Integer, nullable=True)
    raw_line = db.Column(db.Text, nullable=False)
    line_number = db.Column(db.Integer, nullable=False, default=1)
    parsed_metadata_json = db.Column(db.Text, default='{}')

    def to_dict(self):
        try:
            parsed_metadata = json.loads(self.parsed_metadata_json or '{}')
        except json.JSONDecodeError:
            parsed_metadata = {}
        return {
            'id': self.id,
            'investigation_id': self.investigation_id,
            'evidence_id': self.evidence_id,
            'timestamp': to_iso(self.timestamp),
            'source_ip': self.source_ip,
            'username': self.username,
            'target_system': self.target_system,
            'event_type': self.event_type,
            'status': self.status,
            'resource': self.resource,
            'bytes_transferred': self.bytes_transferred,
            'raw_line': self.raw_line,
            'line_number': self.line_number,
            'parsed_metadata': parsed_metadata,
        }


class ThreatDetection(db.Model):
    __tablename__ = 'threat_detections'

    id = db.Column(db.Integer, primary_key=True)
    investigation_id = db.Column(db.Integer, db.ForeignKey('investigations.id'), nullable=False, index=True)
    evidence_id = db.Column(db.Integer, db.ForeignKey('evidence.id'), nullable=False, index=True)
    security_event_id = db.Column(db.Integer, db.ForeignKey('security_events.id'), nullable=True)
    timestamp = db.Column(db.DateTime(timezone=True), nullable=False, index=True)
    source_ip = db.Column(db.String(64), nullable=True)
    username = db.Column(db.String(128), nullable=True)
    target_system = db.Column(db.String(128), nullable=True)
    event_category = db.Column(db.String(64), nullable=False)
    threat_severity = db.Column(db.String(32), nullable=False, default='medium')
    confidence_score = db.Column(db.Float, nullable=False, default=0.5)
    detection_method = db.Column(db.String(64), nullable=False, default='rule_based')
    description = db.Column(db.Text, nullable=False)
    detection_reason = db.Column(db.Text, nullable=False)
    supporting_evidence_json = db.Column(db.Text, default='[]')
    is_confirmed = db.Column(db.Boolean, nullable=False, default=False)

    def to_dict(self):
        try:
            supporting_evidence = json.loads(self.supporting_evidence_json or '[]')
        except json.JSONDecodeError:
            supporting_evidence = []
        return {
            'id': self.id,
            'investigation_id': self.investigation_id,
            'evidence_id': self.evidence_id,
            'security_event_id': self.security_event_id,
            'timestamp': to_iso(self.timestamp),
            'source_ip': self.source_ip,
            'username': self.username,
            'target_system': self.target_system,
            'event_category': self.event_category,
            'threat_severity': self.threat_severity,
            'confidence_score': round(self.confidence_score, 2),
            'detection_method': self.detection_method,
            'description': self.description,
            'detection_reason': self.detection_reason,
            'supporting_evidence': supporting_evidence,
            'is_confirmed': self.is_confirmed,
            'assessment_note': (
                'Confirmed incident'
                if self.is_confirmed
                else 'Suspicious indicator observed in evidence (requires analyst verification)'
            ),
        }


class AttackTimeline(db.Model):
    __tablename__ = 'attack_timeline'

    id = db.Column(db.Integer, primary_key=True)
    investigation_id = db.Column(db.Integer, db.ForeignKey('investigations.id'), nullable=False, index=True)
    step_order = db.Column(db.Integer, nullable=False)
    timestamp = db.Column(db.DateTime(timezone=True), nullable=False, index=True)
    stage_name = db.Column(db.String(100), nullable=False)
    event_description = db.Column(db.Text, nullable=False)
    observation_type = db.Column(db.String(32), nullable=False, default='observed')
    confidence_level = db.Column(db.String(32), nullable=False, default='medium')
    source_ip = db.Column(db.String(64), nullable=True)
    username = db.Column(db.String(128), nullable=True)
    target_system = db.Column(db.String(128), nullable=True)
    connected_event_ids_json = db.Column(db.Text, default='[]')
    evidence_references_json = db.Column(db.Text, default='[]')
    supporting_details = db.Column(db.Text, default='')

    def to_dict(self):
        try:
            connected_ids = json.loads(self.connected_event_ids_json or '[]')
        except json.JSONDecodeError:
            connected_ids = []
        try:
            evidence_refs = json.loads(self.evidence_references_json or '[]')
        except json.JSONDecodeError:
            evidence_refs = []
        return {
            'id': self.id,
            'investigation_id': self.investigation_id,
            'step_order': self.step_order,
            'timestamp': to_iso(self.timestamp),
            'stage_name': self.stage_name,
            'event_description': self.event_description,
            'observation_type': self.observation_type,
            'confidence_level': self.confidence_level,
            'source_ip': self.source_ip,
            'username': self.username,
            'target_system': self.target_system,
            'connected_event_ids': connected_ids,
            'evidence_references': evidence_refs,
            'supporting_details': self.supporting_details,
        }


class InvestigationReport(db.Model):
    __tablename__ = 'investigation_reports'

    id = db.Column(db.Integer, primary_key=True)
    investigation_id = db.Column(db.Integer, db.ForeignKey('investigations.id'), nullable=False, index=True)
    generated_by = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    report_filename = db.Column(db.String(255), nullable=False)
    report_path = db.Column(db.String(500), nullable=False)
    summary_text = db.Column(db.Text, default='')
    sha256_hash = db.Column(db.String(64), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)

    generator = db.relationship('User', foreign_keys=[generated_by])

    def to_dict(self):
        return {
            'id': self.id,
            'investigation_id': self.investigation_id,
            'generated_by': self.generated_by,
            'generated_by_username': self.generator.username if self.generator else None,
            'report_filename': self.report_filename,
            'summary_text': self.summary_text,
            'sha256_hash': self.sha256_hash,
            'created_at': to_iso(self.created_at),
        }


class AuditLog(db.Model):
    __tablename__ = 'audit_logs'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    investigation_id = db.Column(db.Integer, db.ForeignKey('investigations.id'), nullable=True, index=True)
    evidence_id = db.Column(db.Integer, db.ForeignKey('evidence.id'), nullable=True, index=True)
    action = db.Column(db.String(100), nullable=False)
    resource_type = db.Column(db.String(64), nullable=False)
    resource_id = db.Column(db.String(64), nullable=True)
    details = db.Column(db.Text, default='')
    ip_address = db.Column(db.String(64), nullable=True)
    timestamp = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    user = db.relationship('User', foreign_keys=[user_id])

    def to_dict(self):
        return {
            'id': self.id,
            'user_id': self.user_id,
            'username': self.user.username if self.user else 'system',
            'investigation_id': self.investigation_id,
            'evidence_id': self.evidence_id,
            'action': self.action,
            'resource_type': self.resource_type,
            'resource_id': self.resource_id,
            'details': self.details,
            'ip_address': self.ip_address,
            'timestamp': to_iso(self.timestamp),
        }
