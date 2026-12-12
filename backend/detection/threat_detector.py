from collections import defaultdict
import ipaddress
import json
import math
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer

from models import Evidence, SecurityEvent, ThreatDetection

SUSPICIOUS_NLP_TERMS = [
    'failed password',
    'invalid user',
    'usermod',
    'sudo',
    'shadow',
    'encodedcommand',
    'administrators',
    'globaladministrator',
    'outbound_transfer',
    'exfiltrat',
    'truncate',
    'log_clear',
    '.kdbx',
    'payroll',
    '.sql',
    'secrets',
]

SENSITIVE_RESOURCE_KEYWORDS = (
    '/etc/shadow',
    '/etc/passwd',
    '/etc/sudoers',
    '.kdbx',
    '.sql',
    'payroll',
    'customer_records',
    'secrets',
    'api_keys',
    'vault',
    'credentials',
)


def is_external_ip(ip_str: str | None) -> bool:
    if not ip_str:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        # Note: RFC 5737 TEST-NETs (192.0.2.x, 198.51.100.x, 203.0.113.x) are used in
        # synthetic logs as external internet IPs, so treat anything non-RFC1918/loopback as external.
        return not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local)
    except ValueError:
        return False


def _evidence_ref(event: SecurityEvent, filename: str) -> dict:
    return {
        'event_id': event.id,
        'evidence_id': event.evidence_id,
        'filename': filename,
        'line_number': event.line_number,
        'timestamp': event.timestamp.isoformat() if event.timestamp else None,
        'raw_line': event.raw_line,
    }


def _nlp_suspicion_score(events: list[SecurityEvent]) -> list[float]:
    if not events:
        return []
    corpus = [e.raw_line.lower() for e in events]
    try:
        vectorizer = TfidfVectorizer(vocabulary=SUSPICIOUS_NLP_TERMS, ngram_range=(1, 2))
        matrix = vectorizer.fit_transform(corpus)
        scores = np.asarray(matrix.sum(axis=1)).ravel().tolist()
        return [float(s) for s in scores]
    except Exception:
        return [
            sum(1.0 for term in SUSPICIOUS_NLP_TERMS if term in text) * 0.25
            for text in corpus
        ]


def _ml_anomaly_flags(events: list[SecurityEvent]) -> list[tuple[bool, float]]:
    """Run Scikit-learn IsolationForest over behavioral log features."""
    if len(events) < 5:
        return [(False, 0.0) for _ in events]

    ip_counts = defaultdict(int)
    user_counts = defaultdict(int)
    for ev in events:
        if ev.source_ip:
            ip_counts[ev.source_ip] += 1
        if ev.username:
            user_counts[ev.username] += 1

    features = []
    for ev in events:
        hour = ev.timestamp.hour if ev.timestamp else 12
        ext = 1.0 if is_external_ip(ev.source_ip) else 0.0
        failed = 1.0 if ev.status == 'failed' else 0.0
        high_risk_type = 1.0 if ev.event_type in (
            'privilege_escalation',
            'log_tampering',
            'network_activity',
            'file_access',
            'process_execution',
        ) else 0.0
        log_bytes = math.log10(max(ev.bytes_transferred or 0, 1))
        ip_freq = float(ip_counts.get(ev.source_ip, 0))
        user_freq = float(user_counts.get(ev.username, 0))
        features.append([hour, ext, failed, high_risk_type, log_bytes, ip_freq, user_freq])

    X = np.array(features, dtype=float)
    model = IsolationForest(contamination=0.22, random_state=42, n_estimators=100)
    preds = model.fit_predict(X)
    raw_scores = -model.decision_function(X)  # higher means more anomalous

    min_s, max_s = float(np.min(raw_scores)), float(np.max(raw_scores))
    span = max(max_s - min_s, 1e-6)

    results = []
    for pred, score in zip(preds, raw_scores):
        norm = float((score - min_s) / span)
        results.append((pred == -1, norm))
    return results


def analyze_evidence_events(evidence: Evidence, events: list[SecurityEvent]) -> list[ThreatDetection]:
    """
    Analyze SecurityEvents for an Evidence item using:
    1. Rule-based forensic heuristics
    2. NLP keyword weighting (TF-IDF)
    3. Machine learning anomaly detection (IsolationForest)
    """
    if not events:
        return []

    events_sorted = sorted(events, key=lambda e: e.timestamp)
    nlp_scores = _nlp_suspicion_score(events_sorted)
    ml_flags = _ml_anomaly_flags(events_sorted)

    detections: list[ThreatDetection] = []
    seen_rule_keys: set[tuple] = set()

    # Track failed logins by IP and by username for brute-force & compromise correlation
    failed_by_ip: dict[str, list[SecurityEvent]] = defaultdict(list)
    failed_by_user: dict[str, list[SecurityEvent]] = defaultdict(list)

    for idx, ev in enumerate(events_sorted):
        raw_lower = ev.raw_line.lower()
        res_lower = (ev.resource or '').lower()
        ext_ip = is_external_ip(ev.source_ip)

        if ev.event_type == 'login' and ev.status == 'failed':
            if ev.source_ip:
                failed_by_ip[ev.source_ip].append(ev)
            if ev.username:
                failed_by_user[ev.username].append(ev)

        # Rule 1: Successful login after repeated failures from same IP or targeting same user
        if ev.event_type == 'login' and ev.status == 'success':
            prior_ip_fails = [
                f for f in failed_by_ip.get(ev.source_ip or '', [])
                if 0 <= (ev.timestamp - f.timestamp).total_seconds() <= 1800
            ]
            prior_user_fails = [
                f for f in failed_by_user.get(ev.username or '', [])
                if 0 <= (ev.timestamp - f.timestamp).total_seconds() <= 1800
            ]
            prior_fails = prior_ip_fails if len(prior_ip_fails) >= len(prior_user_fails) else prior_user_fails

            if len(prior_fails) >= 3:
                refs = [_evidence_ref(f, evidence.original_filename) for f in prior_fails[-5:]]
                refs.append(_evidence_ref(ev, evidence.original_filename))
                detections.append(ThreatDetection(
                    investigation_id=evidence.investigation_id,
                    evidence_id=evidence.id,
                    security_event_id=ev.id,
                    timestamp=ev.timestamp,
                    source_ip=ev.source_ip,
                    username=ev.username,
                    target_system=ev.target_system,
                    event_category='Suspicious Authentication After Failures',
                    threat_severity='high',
                    confidence_score=0.88,
                    detection_method='rule_based',
                    description=(
                        f'Successful login for account "{ev.username or "unknown"}" from '
                        f'{ev.source_ip or "unknown IP"} immediately after {len(prior_fails)} failed attempts.'
                    ),
                    detection_reason=(
                        f'Detected {len(prior_fails)} failed authentication attempts within 30 minutes '
                        'followed by a successful login—a strong indicator of possible credential compromise.'
                    ),
                    supporting_evidence_json=json.dumps(refs),
                    is_confirmed=False,
                ))
            elif ext_ip and ev.timestamp.hour in range(0, 6):
                detections.append(ThreatDetection(
                    investigation_id=evidence.investigation_id,
                    evidence_id=evidence.id,
                    security_event_id=ev.id,
                    timestamp=ev.timestamp,
                    source_ip=ev.source_ip,
                    username=ev.username,
                    target_system=ev.target_system,
                    event_category='Unusual Off-Hours External Login',
                    threat_severity='medium',
                    confidence_score=0.72,
                    detection_method='rule_based',
                    description=(
                        f'Off-hours login at {ev.timestamp.strftime("%H:%M UTC")} by '
                        f'"{ev.username or "unknown"}" from external IP {ev.source_ip}.'
                    ),
                    detection_reason='External IP authentication occurred during off-hours window (00:00–05:59 UTC).',
                    supporting_evidence_json=json.dumps([_evidence_ref(ev, evidence.original_filename)]),
                    is_confirmed=False,
                ))

        # Rule 2: Privilege escalation indicators
        if ev.event_type == 'privilege_escalation' or any(
            kw in raw_lower for kw in ('usermod -ag', 'localgroup administrators', 'globaladministrator', '/etc/sudoers')
        ):
            detections.append(ThreatDetection(
                investigation_id=evidence.investigation_id,
                evidence_id=evidence.id,
                security_event_id=ev.id,
                timestamp=ev.timestamp,
                source_ip=ev.source_ip,
                username=ev.username,
                target_system=ev.target_system,
                event_category='Privilege Escalation Indicator',
                threat_severity='critical' if ('usermod' in raw_lower or 'administrator' in raw_lower or 'role' in raw_lower) else 'high',
                confidence_score=0.86,
                detection_method='rule_based',
                description=(
                    f'Potential privilege escalation by "{ev.username or "unknown"}" on '
                    f'{ev.target_system or "target host"} ({ev.resource or "elevated command"}).'
                ),
                detection_reason='Log indicates administrative group membership modification, role assignment, or root elevation.',
                supporting_evidence_json=json.dumps([_evidence_ref(ev, evidence.original_filename)]),
                is_confirmed=False,
            ))

        # Rule 3: Suspicious / encoded command execution
        if ev.event_type == 'process_execution' or 'encodedcommand' in raw_lower:
            detections.append(ThreatDetection(
                investigation_id=evidence.investigation_id,
                evidence_id=evidence.id,
                security_event_id=ev.id,
                timestamp=ev.timestamp,
                source_ip=ev.source_ip,
                username=ev.username,
                target_system=ev.target_system,
                event_category='Suspicious Command Execution',
                threat_severity='high',
                confidence_score=0.81,
                detection_method='nlp_pattern',
                description=(
                    f'Suspicious process/script execution by "{ev.username or "unknown"}" on '
                    f'{ev.target_system or "endpoint"}.'
                ),
                detection_reason='Detected obfuscated or administrative command-line execution indicators.',
                supporting_evidence_json=json.dumps([_evidence_ref(ev, evidence.original_filename)]),
                is_confirmed=False,
            ))

        # Rule 4: Sensitive file access
        if any(kw in res_lower or kw in raw_lower for kw in SENSITIVE_RESOURCE_KEYWORDS):
            detections.append(ThreatDetection(
                investigation_id=evidence.investigation_id,
                evidence_id=evidence.id,
                security_event_id=ev.id,
                timestamp=ev.timestamp,
                source_ip=ev.source_ip,
                username=ev.username,
                target_system=ev.target_system,
                event_category='Sensitive File Access',
                threat_severity='high',
                confidence_score=0.84,
                detection_method='rule_based',
                description=(
                    f'Sensitive resource accessed by "{ev.username or "unknown"}": '
                    f'{ev.resource or "restricted file"}.'
                ),
                detection_reason='Access matched high-value credential, database backup, or confidential export pattern.',
                supporting_evidence_json=json.dumps([_evidence_ref(ev, evidence.original_filename)]),
                is_confirmed=False,
            ))

        # Rule 5: Large outbound transfer / potential exfiltration
        if (ev.bytes_transferred and ev.bytes_transferred >= 50 * 1024 * 1024) or (
            ev.event_type == 'network_activity' and any(k in raw_lower for k in ('outbound', 'upload', 'exfiltrat'))
        ):
            mb = round((ev.bytes_transferred or 0) / (1024 * 1024), 1)
            detections.append(ThreatDetection(
                investigation_id=evidence.investigation_id,
                evidence_id=evidence.id,
                security_event_id=ev.id,
                timestamp=ev.timestamp,
                source_ip=ev.source_ip,
                username=ev.username,
                target_system=ev.target_system,
                event_category='Potential Data Exfiltration',
                threat_severity='critical' if mb >= 100 else 'high',
                confidence_score=0.83,
                detection_method='statistical_anomaly',
                description=(
                    f'Unusual outbound transfer ({mb} MB) initiated by "{ev.username or "unknown"}" '
                    f'toward {ev.resource or "external destination"}.'
                ),
                detection_reason='Outbound data volume significantly exceeds baseline session activity.',
                supporting_evidence_json=json.dumps([_evidence_ref(ev, evidence.original_filename)]),
                is_confirmed=False,
            ))

        # Rule 6: Log tampering / anti-forensics
        if ev.event_type == 'log_tampering':
            detections.append(ThreatDetection(
                investigation_id=evidence.investigation_id,
                evidence_id=evidence.id,
                security_event_id=ev.id,
                timestamp=ev.timestamp,
                source_ip=ev.source_ip,
                username=ev.username,
                target_system=ev.target_system,
                event_category='Anti-Forensic Log Tampering Indicator',
                threat_severity='critical',
                confidence_score=0.91,
                detection_method='rule_based',
                description=(
                    f'Attempted audit/system log modification or truncation on '
                    f'{ev.target_system or "host"} by "{ev.username or "unknown"}".'
                ),
                detection_reason='Log clearing or truncation indicators often signal an attempt to conceal unauthorized activity.',
                supporting_evidence_json=json.dumps([_evidence_ref(ev, evidence.original_filename)]),
                is_confirmed=False,
            ))

        # ML + NLP Anomaly check (only emit if not already covered by a specific rule on this event)
        already_flagged = any(d.security_event_id == ev.id for d in detections)
        is_ml_anomaly, anomaly_score = ml_flags[idx]
        nlp_score = nlp_scores[idx]
        if not already_flagged and is_ml_anomaly and (anomaly_score >= 0.65 or nlp_score >= 0.6):
            if ev.status != 'failed':  # failed bursts are aggregated below
                detections.append(ThreatDetection(
                    investigation_id=evidence.investigation_id,
                    evidence_id=evidence.id,
                    security_event_id=ev.id,
                    timestamp=ev.timestamp,
                    source_ip=ev.source_ip,
                    username=ev.username,
                    target_system=ev.target_system,
                    event_category='ML Behavioral Anomaly',
                    threat_severity='medium',
                    confidence_score=min(0.79, 0.55 + anomaly_score * 0.25),
                    detection_method='ml_isolation_forest',
                    description=(
                        f'Isolation Forest flagged anomalous activity for "{ev.username or "unknown"}" '
                        f'from {ev.source_ip or "unknown IP"} ({ev.event_type}).'
                    ),
                    detection_reason=(
                        f'Event deviated from dataset behavioral baseline (ML anomaly score {anomaly_score:.2f}, '
                        f'NLP risk score {nlp_score:.2f}).'
                    ),
                    supporting_evidence_json=json.dumps([_evidence_ref(ev, evidence.original_filename)]),
                    is_confirmed=False,
                ))

    # Aggregated Rule: Brute-Force / Repeated Failed Logins per IP
    for ip, fail_events in failed_by_ip.items():
        if len(fail_events) >= 3:
            key = ('brute_ip', ip)
            if key in seen_rule_keys:
                continue
            seen_rule_keys.add(key)
            first_ev = fail_events[0]
            last_ev = fail_events[-1]
            targeted_users = sorted({e.username for e in fail_events if e.username})
            severity = 'high' if len(fail_events) >= 5 else 'medium'
            detections.append(ThreatDetection(
                investigation_id=evidence.investigation_id,
                evidence_id=evidence.id,
                security_event_id=first_ev.id,
                timestamp=first_ev.timestamp,
                source_ip=ip,
                username=', '.join(targeted_users) if targeted_users else None,
                target_system=first_ev.target_system,
                event_category='Possible Brute-Force / Repeated Failed Logins',
                threat_severity=severity,
                confidence_score=min(0.94, 0.65 + len(fail_events) * 0.03),
                detection_method='rule_based',
                description=(
                    f'{len(fail_events)} failed authentication attempts from {ip} '
                    f'targeting account(s): {", ".join(targeted_users) or "unknown"}.'
                ),
                detection_reason=(
                    f'Observed {len(fail_events)} failed login events between '
                    f'{first_ev.timestamp.strftime("%H:%M:%S")} and {last_ev.timestamp.strftime("%H:%M:%S UTC")}.'
                ),
                supporting_evidence_json=json.dumps(
                    [_evidence_ref(e, evidence.original_filename) for e in fail_events[:8]]
                ),
                is_confirmed=False,
            ))

    detections.sort(key=lambda d: d.timestamp)
    return detections
