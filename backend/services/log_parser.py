import csv
from datetime import datetime, timezone
import io
import json
import re
from pathlib import Path

from services.evidence_service import decode_untrusted_text

ISO_TS_RE = re.compile(r'(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)')
SYSLOG_TS_RE = re.compile(r'^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})')
IPV4_RE = re.compile(r'\b((?:\d{1,3}\.){3}\d{1,3})\b')
KV_RE = re.compile(r'(\w+)=(".*?"|\S+)')


def parse_timestamp(value) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if not value:
        return datetime.now(timezone.utc)

    raw = str(value).strip()
    if raw.endswith('Z'):
        raw = raw[:-1] + '+00:00'
    for fmt in (
        None,
        '%Y-%m-%d %H:%M:%S',
        '%Y-%m-%d %H:%M:%S.%f',
        '%Y/%m/%d %H:%M:%S',
        '%d/%b/%Y:%H:%M:%S',
    ):
        try:
            if fmt is None:
                dt = datetime.fromisoformat(raw)
            else:
                dt = datetime.strptime(raw, fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue

    # Syslog format e.g. "Dec 11 03:01:14"
    try:
        dt = datetime.strptime(f'{datetime.now(timezone.utc).year} {raw}', '%Y %b %d %H:%M:%S')
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


def _normalize_event_type(action_str: str, raw_text: str) -> str:
    combined = f'{action_str} {raw_text}'.lower()
    if any(k in combined for k in ('log_clear', 'truncate', 'clear_log', 'wevtutil cl', 'rm -rf /var/log')):
        return 'log_tampering'
    if any(k in combined for k in ('privilege', 'sudo', 'usermod', 'localgroup administrators', 'role', 'admin', 'escalat')):
        return 'privilege_escalation'
    if any(k in combined for k in ('outbound_transfer', 'exfiltrat', 'data_transfer', 'upload', 'scp ', 'curl ')):
        return 'network_activity'
    if any(k in combined for k in ('file_access', 'file_read', '/etc/shadow', '.kdbx', '.sql', 'payroll', 'secrets')):
        return 'file_access'
    if any(k in combined for k in ('login', 'logon', 'sshd', 'password', 'publickey', 'auth', 'rdp', 'session')):
        return 'login'
    if any(k in combined for k in ('powershell', 'encodedcommand', 'cmd.exe', 'bash -c', 'process')):
        return 'process_execution'
    return 'system_event'


def _normalize_status(status_str: str, raw_text: str) -> str:
    combined = f'{status_str} {raw_text}'.lower()
    if any(k in combined for k in ('fail', 'denied', 'invalid', 'rejected', 'error', 'unauthorized')):
        return 'failed'
    if any(k in combined for k in ('attempt', 'blocked')):
        return 'attempted'
    if any(k in combined for k in ('accept', 'success', 'completed', 'ok', 'granted')):
        return 'success'
    return status_str.lower() if status_str else 'observed'


def _safe_int(val):
    if val is None or val == '':
        return None
    try:
        return int(float(val))
    except (TypeError, ValueError):
        return None


def _parse_json_records(text: str) -> list[dict]:
    stripped = text.strip()
    records = []
    try:
        data = json.loads(stripped)
        if isinstance(data, list):
            records = [(idx + 1, item) for idx, item in enumerate(data) if isinstance(item, dict)]
        elif isinstance(data, dict):
            # Support wrapper like {"events": [...]}
            for key in ('events', 'logs', 'records', 'data'):
                if isinstance(data.get(key), list):
                    records = [(idx + 1, item) for idx, item in enumerate(data[key]) if isinstance(item, dict)]
                    break
            if not records:
                records = [(1, data)]
    except json.JSONDecodeError:
        for idx, line in enumerate(stripped.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            item = json.loads(line)
            if isinstance(item, dict):
                records.append((idx, item))

    events = []
    for line_no, item in records:
        raw_line = json.dumps(item)
        ts = parse_timestamp(item.get('timestamp') or item.get('time') or item.get('ts') or item.get('@timestamp'))
        src_ip = item.get('source_ip') or item.get('src_ip') or item.get('ip') or item.get('client_ip')
        username = item.get('username') or item.get('user') or item.get('account')
        target_system = item.get('system') or item.get('target_system') or item.get('host') or item.get('hostname')
        action_val = str(item.get('event_type') or item.get('action') or item.get('event') or '')
        status_val = str(item.get('status') or item.get('outcome') or item.get('result') or '')
        resource = item.get('resource') or item.get('target') or item.get('file') or item.get('url')
        bytes_tx = _safe_int(item.get('bytes_transferred') or item.get('bytes'))
        msg = str(item.get('message') or item.get('details') or '')

        events.append({
            'timestamp': ts,
            'source_ip': str(src_ip) if src_ip else None,
            'username': str(username) if username else None,
            'target_system': str(target_system) if target_system else None,
            'event_type': _normalize_event_type(action_val, f'{msg} {resource or ""}'),
            'status': _normalize_status(status_val, msg),
            'resource': str(resource) if resource else None,
            'bytes_transferred': bytes_tx,
            'raw_line': raw_line,
            'line_number': line_no,
            'parsed_metadata': {
                'message': msg,
                'original_action': action_val,
                'synthetic_demo': bool(item.get('synthetic_demo')),
            },
        })
    return events


def _parse_csv_records(text: str) -> list[dict]:
    reader = csv.DictReader(io.StringIO(text))
    events = []
    for idx, row in enumerate(reader, start=2):
        norm = {(k or '').strip().lower(): (v or '').strip() for k, v in row.items()}
        raw_line = ','.join(f'{k}={v}' for k, v in norm.items() if v)
        ts = parse_timestamp(norm.get('timestamp') or norm.get('time') or norm.get('date'))
        src_ip = norm.get('source_ip') or norm.get('src_ip') or norm.get('ip') or None
        username = norm.get('username') or norm.get('user') or norm.get('account') or None
        target_system = norm.get('system') or norm.get('target_system') or norm.get('host') or None
        action_val = norm.get('action') or norm.get('event_type') or norm.get('event') or ''
        status_val = norm.get('status') or norm.get('outcome') or norm.get('result') or ''
        resource = norm.get('resource') or norm.get('target') or norm.get('file') or None
        bytes_tx = _safe_int(norm.get('bytes_transferred') or norm.get('bytes'))
        details = norm.get('details') or norm.get('message') or ''

        events.append({
            'timestamp': ts,
            'source_ip': src_ip,
            'username': username,
            'target_system': target_system,
            'event_type': _normalize_event_type(action_val, f'{details} {resource or ""}'),
            'status': _normalize_status(status_val, details),
            'resource': resource,
            'bytes_transferred': bytes_tx,
            'raw_line': raw_line,
            'line_number': idx,
            'parsed_metadata': {
                'message': details,
                'original_action': action_val,
            },
        })
    return events


def _parse_text_log_lines(text: str) -> list[dict]:
    events = []
    for idx, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith('#'):
            continue

        # Extract timestamp
        ts_match = ISO_TS_RE.search(line)
        if ts_match:
            ts = parse_timestamp(ts_match.group(1))
            remainder = line[ts_match.end():].strip()
        else:
            sys_match = SYSLOG_TS_RE.search(line)
            if sys_match:
                ts = parse_timestamp(sys_match.group(1))
                remainder = line[sys_match.end():].strip()
            else:
                ts = datetime.now(timezone.utc)
                remainder = line

        # Extract host/system if syslog-like: "<host> <proc>: ..."
        parts = remainder.split(None, 2)
        target_system = parts[0] if parts and not ('=' in parts[0]) else None

        # Extract key=value pairs
        kv = {k.lower(): v.strip('"') for k, v in KV_RE.findall(line)}

        # Extract IP addresses
        ips = IPV4_RE.findall(line)
        src_ip = kv.get('src_ip') or kv.get('source_ip') or (ips[0] if ips else None)

        # Extract username
        username = kv.get('user') or kv.get('username')
        if not username:
            ssh_user = re.search(
                r'(?:for invalid user|for|sudo:\s*)\s*([a-zA-Z0-9_.-]+)',
                line,
                re.IGNORECASE,
            )
            if ssh_user:
                username = ssh_user.group(1)

        # Extract resource / command
        resource = kv.get('target') or kv.get('dst_ip') or kv.get('resource')
        if kv.get('dst_ip') and kv.get('dst_port'):
            resource = f"{kv['dst_ip']}:{kv['dst_port']}"
        if not resource:
            cmd_match = re.search(r'COMMAND=(.+)$', line)
            if cmd_match:
                resource = cmd_match.group(1).strip()

        bytes_tx = _safe_int(kv.get('bytes') or kv.get('bytes_transferred'))
        action_val = kv.get('action') or ''
        status_val = kv.get('status') or ''

        events.append({
            'timestamp': ts,
            'source_ip': src_ip,
            'username': username,
            'target_system': target_system,
            'event_type': _normalize_event_type(action_val, line),
            'status': _normalize_status(status_val, line),
            'resource': resource,
            'bytes_transferred': bytes_tx,
            'raw_line': line,
            'line_number': idx,
            'parsed_metadata': {
                'kv': kv,
                'all_ips': ips,
            },
        })
    return events


def parse_evidence_file(file_path: Path, file_type: str) -> list[dict]:
    """Read an evidence file in read-only mode and parse normalized security events."""
    with open(file_path, 'rb') as fh:
        raw_bytes = fh.read()

    text, _ = decode_untrusted_text(raw_bytes)

    if file_type == 'json':
        events = _parse_json_records(text)
    elif file_type == 'csv':
        events = _parse_csv_records(text)
    else:
        events = _parse_text_log_lines(text)

    events.sort(key=lambda e: e['timestamp'])
    return events
