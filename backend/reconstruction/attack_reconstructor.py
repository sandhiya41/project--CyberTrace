from collections import defaultdict
import json

from models import AttackTimeline, Evidence, SecurityEvent, ThreatDetection, db

STAGE_MAPPING = {
    'Possible Brute-Force / Repeated Failed Logins': ('Credential Access / Brute-Force Probing', 1),
    'Unusual Off-Hours External Login': ('Initial Access (Anomalous Login)', 2),
    'Suspicious Authentication After Failures': ('Initial Access (Post-Failure Authentication)', 2),
    'Privilege Escalation Indicator': ('Privilege Escalation', 3),
    'Suspicious Command Execution': ('Execution / Defense Evasion', 3),
    'Sensitive File Access': ('Collection / Sensitive Data Access', 4),
    'Potential Data Exfiltration': ('Exfiltration Indicator', 5),
    'Anti-Forensic Log Tampering Indicator': ('Defense Evasion / Log Tampering', 6),
    'ML Behavioral Anomaly': ('Anomalous Activity', 2),
}


def _confidence_label(score: float) -> str:
    if score >= 0.8:
        return 'high'
    if score >= 0.6:
        return 'medium'
    return 'low'


def rebuild_investigation_timeline(investigation_id: int) -> list[AttackTimeline]:
    """
    Correlate ThreatDetections chronologically into AttackTimeline entries.
    Clearly distinguishes observed evidence-backed events from inferred stage gaps.
    """
    AttackTimeline.query.filter_by(investigation_id=investigation_id).delete()
    db.session.flush()

    detections = (
        ThreatDetection.query.filter_by(investigation_id=investigation_id)
        .order_by(ThreatDetection.timestamp.asc(), ThreatDetection.id.asc())
        .all()
    )

    if not detections:
        db.session.commit()
        return []

    timeline_entries: list[AttackTimeline] = []
    step_order = 1
    seen_stage_nums = set()

    for det in detections:
        stage_name, stage_num = STAGE_MAPPING.get(
            det.event_category, ('Suspicious Activity', 2)
        )

        # If privilege escalation or data access appears without any observed login stage,
        # record an explicit inferred gap note instead of fabricating an unobserved login event.
        if stage_num >= 3 and 2 not in seen_stage_nums and 1 not in seen_stage_nums and step_order == 1:
            timeline_entries.append(AttackTimeline(
                investigation_id=investigation_id,
                step_order=step_order,
                timestamp=det.timestamp,
                stage_name='Inferred Prior Access Vector (Unobserved)',
                event_description=(
                    'Elevated activity was observed without a preceding login entry in the uploaded logs. '
                    'Earlier access may have occurred prior to the log capture window or in an uncollected source.'
                ),
                observation_type='inferred',
                confidence_level='low',
                source_ip=det.source_ip,
                username=det.username,
                target_system=det.target_system,
                connected_event_ids_json=json.dumps([det.security_event_id] if det.security_event_id else []),
                evidence_references_json=json.dumps([]),
                supporting_details='Forensic gap notice: no direct initial access log line present in current evidence.',
            ))
            step_order += 1

        seen_stage_nums.add(stage_num)

        try:
            refs = json.loads(det.supporting_evidence_json or '[]')
        except json.JSONDecodeError:
            refs = []

        connected_ids = [r['event_id'] for r in refs if isinstance(r, dict) and r.get('event_id')]
        if det.security_event_id and det.security_event_id not in connected_ids:
            connected_ids.append(det.security_event_id)

        entry = AttackTimeline(
            investigation_id=investigation_id,
            step_order=step_order,
            timestamp=det.timestamp,
            stage_name=stage_name,
            event_description=det.description,
            observation_type='observed',
            confidence_level=_confidence_label(det.confidence_score),
            source_ip=det.source_ip,
            username=det.username,
            target_system=det.target_system,
            connected_event_ids_json=json.dumps(connected_ids),
            evidence_references_json=json.dumps(refs),
            supporting_details=det.detection_reason,
        )
        timeline_entries.append(entry)
        db.session.add(entry)
        step_order += 1

    # Add inferred lateral/correlation link summary if multiple distinct stages were observed
    if len(seen_stage_nums) >= 3:
        last_det = detections[-1]
        timeline_entries.append(AttackTimeline(
            investigation_id=investigation_id,
            step_order=step_order,
            timestamp=last_det.timestamp,
            stage_name='Correlated Multi-Stage Incident Hypothesis',
            event_description=(
                f'Correlation across {len(detections)} suspicious detections suggests a multi-stage '
                f'security incident progression across {len(seen_stage_nums)} distinct stages.'
            ),
            observation_type='inferred',
            confidence_level='medium',
            source_ip=last_det.source_ip,
            username=last_det.username,
            target_system=last_det.target_system,
            connected_event_ids_json=json.dumps(
                [d.security_event_id for d in detections if d.security_event_id]
            ),
            evidence_references_json=json.dumps([]),
            supporting_details=(
                'Inferred correlation derived strictly from observed timestamps, shared accounts, '
                'and overlapping IP/system indicators. Analyst confirmation required.'
            ),
        ))
        db.session.add(timeline_entries[-1])

    db.session.commit()
    return timeline_entries


def build_attack_graph(investigation_id: int) -> dict:
    """
    Build interactive React Flow nodes and edges representing:
    Source IP -> User Account -> Target System -> Suspicious Activities / Targets.
    """
    timeline = (
        AttackTimeline.query.filter_by(investigation_id=investigation_id)
        .order_by(AttackTimeline.step_order.asc())
        .all()
    )
    detections = (
        ThreatDetection.query.filter_by(investigation_id=investigation_id)
        .order_by(ThreatDetection.timestamp.asc())
        .all()
    )
    events = SecurityEvent.query.filter_by(investigation_id=investigation_id).all()
    evidences = {e.id: e.original_filename for e in Evidence.query.filter_by(investigation_id=investigation_id).all()}

    nodes = []
    edges = []
    node_ids = set()
    edge_keys = set()

    col_y = defaultdict(int)

    def add_node(node_id: str, label: str, node_type: str, col: int, meta: dict):
        if node_id in node_ids:
            return
        node_ids.add(node_id)
        y = col_y[col] * 135 + 40
        col_y[col] += 1
        nodes.append({
            'id': node_id,
            'type': 'cyberNode',
            'position': {'x': col * 310 + 40, 'y': y},
            'data': {
                'label': label,
                'nodeType': node_type,
                **meta,
            },
        })

    def add_edge(source: str, target: str, label: str, severity: str = 'medium', meta: dict | None = None):
        key = (source, target, label)
        if key in edge_keys or source == target:
            return
        edge_keys.add(key)
        edges.append({
            'id': f'e-{len(edges) + 1}',
            'source': source,
            'target': target,
            'label': label,
            'animated': severity in ('high', 'critical'),
            'data': {'severity': severity, **(meta or {})},
        })

    # Build nodes from detections and observed timeline
    for idx, det in enumerate(detections, start=1):
        try:
            refs = json.loads(det.supporting_evidence_json or '[]')
        except json.JSONDecodeError:
            refs = []

        ip_label = det.source_ip or 'Unknown Source IP'
        ip_node_id = f'ip:{ip_label}'
        add_node(ip_node_id, ip_label, 'source_ip', 0, {
            'subtitle': 'Source IP Address',
            'severity': det.threat_severity,
            'evidence': refs,
        })

        user_label = (det.username or 'unknown_account').split(',')[0].strip()
        user_node_id = f'user:{user_label}'
        add_node(user_node_id, user_label, 'user', 1, {
            'subtitle': 'User Account',
            'severity': det.threat_severity,
            'evidence': refs,
        })
        add_edge(ip_node_id, user_node_id, f'Step {idx}: Auth / Origin', det.threat_severity, {'detection_id': det.id})

        sys_label = det.target_system or 'Target Host'
        sys_node_id = f'sys:{sys_label}'
        add_node(sys_node_id, sys_label, 'system', 2, {
            'subtitle': 'Affected System',
            'severity': det.threat_severity,
            'evidence': refs,
        })
        add_edge(user_node_id, sys_node_id, det.event_category[:28], det.threat_severity, {'detection_id': det.id})

        act_node_id = f'det:{det.id}'
        add_node(act_node_id, det.event_category, 'activity', 3, {
            'subtitle': f'{det.threat_severity.upper()} • {int(det.confidence_score * 100)}% conf',
            'description': det.description,
            'reason': det.detection_reason,
            'severity': det.threat_severity,
            'timestamp': det.timestamp.isoformat() if det.timestamp else None,
            'evidence': refs,
        })
        add_edge(sys_node_id, act_node_id, f'#{idx} ({det.threat_severity})', det.threat_severity, {'detection_id': det.id})

    # If there are parsed events without detections yet, add baseline context node
    if not detections and events:
        sample = events[0]
        fname = evidences.get(sample.evidence_id, 'evidence')
        add_node('summary:clean', f'{len(events)} Normal Events', 'system', 1, {
            'subtitle': f'From {fname}',
            'severity': 'low',
            'description': 'No high-risk detections triggered in current evidence.',
        })

    return {
        'investigation_id': investigation_id,
        'nodes': nodes,
        'edges': edges,
        'timeline_steps': len(timeline),
    }
