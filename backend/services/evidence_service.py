import hashlib
import json
from pathlib import Path
import uuid
from werkzeug.utils import secure_filename

from models import Evidence, db
from services.audit_service import record_audit

ALLOWED_EXTENSIONS = {'log', 'csv', 'json', 'txt'}


def get_file_extension(filename: str) -> str:
    if not filename or '.' not in filename:
        return ''
    return filename.rsplit('.', 1)[1].lower()


def is_allowed_file(filename: str) -> bool:
    return get_file_extension(filename) in ALLOWED_EXTENSIONS


def compute_sha256_bytes(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def compute_sha256_file(file_path: Path) -> str:
    digest = hashlib.sha256()
    with open(file_path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(65536), b''):
            digest.update(chunk)
    return digest.hexdigest()


def decode_untrusted_text(raw_bytes: bytes) -> tuple[str, str]:
    """Validate that uploaded bytes represent safe plain text, never binary/executable data."""
    if b'\x00' in raw_bytes:
        raise ValueError('Binary or executable content detected. Only text-based forensic logs are allowed.')

    # Reject common executable magic headers (PE/MZ, ELF, Mach-O, ZIP/JAR)
    magic_prefixes = (b'MZ', b'\x7fELF', b'\xca\xfe\xba\xbe', b'PK\x03\x04')
    if raw_bytes.startswith(magic_prefixes):
        raise ValueError('Executable or archive file signature rejected for security.')

    try:
        return raw_bytes.decode('utf-8'), 'utf-8'
    except UnicodeDecodeError:
        try:
            return raw_bytes.decode('latin-1'), 'latin-1'
        except UnicodeDecodeError as exc:
            raise ValueError('Unable to decode file as valid text.') from exc


def extract_metadata(text: str, file_type: str) -> dict:
    lines = [line for line in text.splitlines() if line.strip()]
    metadata = {
        'line_count': len(lines),
        'character_count': len(text),
        'contains_synthetic_marker': 'SYNTHETIC' in text.upper(),
    }
    if file_type == 'json':
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                metadata['json_record_count'] = len(parsed)
                if parsed and isinstance(parsed[0], dict):
                    metadata['fields'] = list(parsed[0].keys())[:15]
            elif isinstance(parsed, dict):
                metadata['json_keys'] = list(parsed.keys())[:15]
        except json.JSONDecodeError:
            metadata['format_note'] = 'NDJSON or line-delimited JSON'
    elif file_type == 'csv' and lines:
        metadata['csv_headers'] = [h.strip() for h in lines[0].split(',')][:15]
    return metadata


def store_evidence_bytes(
    raw_bytes: bytes,
    original_filename: str,
    investigation_id: int,
    user_id: int,
    upload_folder: Path,
    max_bytes: int,
    is_synthetic: bool = False,
) -> Evidence:
    safe_name = secure_filename(original_filename or '')
    if not safe_name or not is_allowed_file(safe_name):
        raise ValueError('Unsupported file type. Allowed extensions: .log, .csv, .json, .txt')

    if len(raw_bytes) == 0:
        raise ValueError('Uploaded file is empty.')

    if len(raw_bytes) > max_bytes:
        raise ValueError(f'File exceeds maximum allowed size of {max_bytes // (1024 * 1024)} MB.')

    text, encoding = decode_untrusted_text(raw_bytes)
    file_type = get_file_extension(safe_name)
    if file_type == 'json':
        # Validate JSON or NDJSON structure before storing
        stripped = text.strip()
        try:
            json.loads(stripped)
        except json.JSONDecodeError:
            ndjson_lines = [line for line in stripped.splitlines() if line.strip()]
            if not ndjson_lines:
                raise ValueError('JSON file contains no valid JSON data.')
            for line in ndjson_lines[:20]:
                try:
                    json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError('Invalid JSON syntax in uploaded evidence file.') from exc

    sha256_hash = compute_sha256_bytes(raw_bytes)
    stored_filename = f'{uuid.uuid4().hex}_{safe_name}'
    upload_folder.mkdir(parents=True, exist_ok=True)
    dest_path = upload_folder / stored_filename

    with open(dest_path, 'wb') as fh:
        fh.write(raw_bytes)

    metadata = extract_metadata(text, file_type)
    metadata['encoding'] = encoding

    evidence = Evidence(
        investigation_id=investigation_id,
        uploaded_by=user_id,
        original_filename=safe_name,
        stored_filename=stored_filename,
        file_type=file_type,
        file_size=len(raw_bytes),
        sha256_hash=sha256_hash,
        analysis_status='pending',
        integrity_verified=True,
        is_synthetic=is_synthetic or metadata.get('contains_synthetic_marker', False),
        metadata_json=json.dumps(metadata),
    )
    db.session.add(evidence)
    db.session.commit()

    record_audit(
        action='EVIDENCE_UPLOADED',
        resource_type='evidence',
        resource_id=evidence.id,
        user_id=user_id,
        investigation_id=investigation_id,
        evidence_id=evidence.id,
        details=(
            f'Uploaded "{safe_name}" ({len(raw_bytes)} bytes, SHA-256: {sha256_hash}). '
            'Original evidence preserved unmodified.'
        ),
    )
    return evidence


def verify_evidence_integrity(evidence: Evidence, upload_folder: Path, user_id=None) -> tuple[bool, str]:
    """Recompute SHA-256 on disk and compare with the recorded custody hash."""
    file_path = upload_folder / evidence.stored_filename
    if not file_path.exists():
        evidence.integrity_verified = False
        db.session.commit()
        return False, 'Evidence file missing from custody storage.'

    current_hash = compute_sha256_file(file_path)
    verified = current_hash == evidence.sha256_hash
    evidence.integrity_verified = verified
    db.session.commit()

    if user_id is not None:
        record_audit(
            action='EVIDENCE_INTEGRITY_VERIFIED' if verified else 'EVIDENCE_INTEGRITY_MISMATCH',
            resource_type='evidence',
            resource_id=evidence.id,
            user_id=user_id,
            investigation_id=evidence.investigation_id,
            evidence_id=evidence.id,
            details=f'SHA-256 verification {"passed" if verified else "FAILED"} ({current_hash}).',
        )

    return verified, current_hash
