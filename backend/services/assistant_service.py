import json
import re
import urllib.error
import urllib.request
from flask import current_app

from models import AttackTimeline, Evidence, Investigation, SecurityEvent, ThreatDetection

IP_IN_PROMPT_RE = re.compile(r'\b((?:\d{1,3}\.){3}\d{1,3})\b')


def _build_investigation_context(investigation: Investigation) -> dict:
    evidences = Evidence.query.filter_by(investigation_id=investigation.id).all()
    detections = (
        ThreatDetection.query.filter_by(investigation_id=investigation.id)
        .order_by(ThreatDetection.timestamp.asc())
        .all()
    )
    timeline = (
        AttackTimeline.query.filter_by(investigation_id=investigation.id)
        .order_by(AttackTimeline.step_order.asc())
        .all()
    )
    events = SecurityEvent.query.filter_by(investigation_id=investigation.id).all()

    return {
        'investigation': investigation,
        'evidences': evidences,
        'detections': detections,
        'timeline': timeline,
        'events': events,
    }


def _try_openai_llm(context: dict, question: str) -> str | None:
    api_key = current_app.config.get('OPENAI_API_KEY')
    if not api_key:
        return None

    inv = context['investigation']
    detections_summary = [
        {
            'timestamp': d.timestamp.isoformat(),
            'severity': d.threat_severity,
            'category': d.event_category,
            'source_ip': d.source_ip,
            'username': d.username,
            'target_system': d.target_system,
            'description': d.description,
            'reason': d.detection_reason,
            'confidence': d.confidence_score,
        }
        for d in context['detections'][:25]
    ]
    timeline_summary = [
        {
            'step': t.step_order,
            'type': t.observation_type,
            'stage': t.stage_name,
            'timestamp': t.timestamp.isoformat(),
            'description': t.event_description,
            'confidence': t.confidence_level,
        }
        for t in context['timeline'][:20]
    ]

    system_prompt = (
        'You are CyberTrace AI, a senior digital forensics assistant. '
        'Answer strictly using the provided investigation evidence. '
        'Never invent missing events or claim confirmed attribution when data only shows suspicious indicators. '
        'Distinguish observed events from inferred stages clearly.'
    )
    user_payload = (
        f'Investigation: {inv.title} (ID: {inv.id}, Severity: {inv.severity}, Demo: {inv.is_demo})\n'
        f'Total parsed events: {len(context["events"])}, Evidence files: {len(context["evidences"])}\n'
        f'Detections: {json.dumps(detections_summary)}\n'
        f'Timeline: {json.dumps(timeline_summary)}\n\n'
        f'Analyst Question: {question}'
    )

    body = json.dumps({
        'model': current_app.config.get('OPENAI_MODEL', 'gpt-4o-mini'),
        'messages': [
            {'role': 'system', 'content': system_prompt},
            {'role': 'user', 'content': user_payload},
        ],
        'temperature': 0.2,
        'max_tokens': 550,
    }).encode('utf-8')

    req = urllib.request.Request(
        'https://api.openai.com/v1/chat/completions',
        data=body,
        headers={
            'Content-Type': 'application/json',
            'Authorization': f'Bearer {api_key}',
        },
        method='POST',
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode('utf-8'))
            return data['choices'][0]['message']['content'].strip()
    except (urllib.error.URLError, KeyError, IndexError, TimeoutError, json.JSONDecodeError):
        return None


def _rule_based_forensic_answer(context: dict, question: str) -> str:
    inv = context['investigation']
    evidences = context['evidences']
    detections = context['detections']
    timeline = context['timeline']
    events = context['events']
    q = question.lower().strip()

    if not evidences:
        return (
            f'Investigation "{inv.title}" currently has no uploaded evidence files. '
            'Upload a .log, .csv, .json, or .txt file and run analysis so I can examine events, '
            'correlate suspicious activity, and cite supporting log lines.'
        )

    if not detections:
        return (
            f'I reviewed {len(events)} parsed security events across {len(evidences)} evidence file(s) '
            f'in "{inv.title}". No suspicious threat rules or anomaly thresholds were triggered. '
            'All observed activity currently appears consistent with baseline behavior, though '
            'investigators should still verify whether the log capture window covers the full incident timeframe.'
        )

    sev_rank = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}
    sorted_by_sev = sorted(
        detections,
        key=lambda d: (sev_rank.get(d.threat_severity, 0), d.confidence_score),
        reverse=True,
    )

    # Check if user asked about a specific IP address
    ip_matches = IP_IN_PROMPT_RE.findall(question)
    if ip_matches or ('ip' in q and 'suspicious' in q):
        target_ip = ip_matches[0] if ip_matches else None
        if not target_ip:
            ips = [d.source_ip for d in sorted_by_sev if d.source_ip]
            target_ip = ips[0] if ips else None

        if target_ip:
            ip_events = [e for e in events if e.source_ip == target_ip]
            ip_dets = [d for d in detections if d.source_ip == target_ip]
            if ip_dets or ip_events:
                failed_cnt = sum(1 for e in ip_events if e.status == 'failed')
                success_cnt = sum(1 for e in ip_events if e.status == 'success')
                reasons = '\n'.join(f'- [{d.threat_severity.upper()}] {d.event_category}: {d.detection_reason}' for d in ip_dets[:5])
                return (
                    f'**Analysis of IP `{target_ip}`:**\n'
                    f'- Observed `{len(ip_events)}` total event(s) ({failed_cnt} failed, {success_cnt} succeeded).\n'
                    f'- Triggered `{len(ip_dets)}` suspicious detection(s):\n{reasons}\n\n'
                    '**Forensic Note:** These indicators suggest suspicious behavior originating from or involving '
                    f'`{target_ip}`, but attribution should be verified against firewall/VPN and ISP logs.'
                )

    # Prioritize which event to investigate first
    if any(k in q for k in ('first', 'priorit', 'start', 'urgent', 'triage')):
        top = sorted_by_sev[0]
        return (
            f'**Recommended First Triage Target:**\n'
            f'Start with **[{top.threat_severity.upper()}] {top.event_category}** at `{top.timestamp.isoformat()}`:\n'
            f'- **What was observed:** {top.description}\n'
            f'- **Why it matters:** {top.detection_reason}\n'
            f'- **Actors / Systems:** IP `{top.source_ip or "N/A"}`, Account `{top.username or "N/A"}`, '
            f'Host `{top.target_system or "N/A"}`.\n\n'
            'After triaging this critical indicator, trace backwards to the earliest authentication anomaly '
            'to confirm how initial access occurred.'
        )

    # Explain timeline / sequence
    if any(k in q for k in ('timeline', 'sequence', 'reconstruct', 'order', 'chronolog')):
        lines = []
        for t in timeline[:10]:
            tag = 'OBSERVED' if t.observation_type == 'observed' else 'INFERRED'
            lines.append(
                f'{t.step_order}. [{tag} | {t.confidence_level.upper()}] **{t.stage_name}** '
                f'(`{t.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")}`): {t.event_description}'
            )
        return (
            f'**Reconstructed Attack Timeline for "{inv.title}":**\n'
            + '\n'.join(lines)
            + '\n\n*Note: "OBSERVED" steps map directly to log lines; "INFERRED" steps represent analytical correlations or visibility gaps.*'
        )

    # Supporting evidence citations
    if any(k in q for k in ('evidence', 'proof', 'support', 'log', 'hash', 'line')):
        ev_lines = []
        for ev in evidences:
            ev_lines.append(f'- `{ev.original_filename}` (SHA-256: `{ev.sha256_hash[:16]}...`, Integrity Verified: {ev.integrity_verified})')
        ref_lines = []
        for det in sorted_by_sev[:4]:
            try:
                refs = json.loads(det.supporting_evidence_json or '[]')
            except json.JSONDecodeError:
                refs = []
            for r in refs[:2]:
                ref_lines.append(
                    f'- Line {r.get("line_number")} (`{r.get("filename")}`): `{r.get("raw_line", "")[:140]}`'
                )
        return (
            '**Supporting Forensic Evidence:**\n'
            + '\n'.join(ev_lines)
            + '\n\n**Key Log Excerpts:**\n'
            + ('\n'.join(ref_lines) if ref_lines else '- No raw line excerpts attached.')
        )

    # Additional evidence recommendations
    if any(k in q for k in ('collect', 'recommend', 'next', 'mitigat', 'additional')):
        return (
            '**Recommended Additional Evidence & Next Steps:**\n'
            '1. Collect perimeter firewall / NetFlow logs around the detected outbound transfer timestamps to confirm total bytes exfiltrated.\n'
            '2. Preserve volatile memory (RAM) and full process creation telemetry (Sysmon / auditd) from affected hosts.\n'
            '3. Audit all privilege/group membership changes and rotate credentials for any affected service or admin accounts.\n'
            '4. Cross-check external source IPs against threat intelligence and corporate VPN/MFA logs.'
        )

    # Default comprehensive investigation summary ("What happened?")
    crit_cnt = sum(1 for d in detections if d.threat_severity == 'critical')
    high_cnt = sum(1 for d in detections if d.threat_severity == 'high')
    ips = sorted({d.source_ip for d in detections if d.source_ip})
    users = sorted({d.username for d in detections if d.username})
    systems = sorted({d.target_system for d in detections if d.target_system})
    top_findings = '\n'.join(
        f'- **[{d.threat_severity.upper()}] {d.event_category}** ({d.timestamp.strftime("%H:%M:%S UTC")}): {d.description}'
        for d in sorted_by_sev[:5]
    )

    return (
        f'**Investigation Summary — {inv.title}**\n'
        f'Analyzed `{len(events)}` security events across `{len(evidences)}` evidence file(s) and flagged '
        f'`{len(detections)}` suspicious indicator(s) ({crit_cnt} critical, {high_cnt} high).\n\n'
        f'**Key Entities Involved:**\n'
        f'- Source IPs: {", ".join(ips) if ips else "None identified"}\n'
        f'- Accounts: {", ".join(users) if users else "None identified"}\n'
        f'- Target Systems: {", ".join(systems) if systems else "None identified"}\n\n'
        f'**Top Suspicious Findings:**\n{top_findings}\n\n'
        '*Assessment Note: Findings reflect automated rule-based, NLP, and Isolation Forest anomaly detection on uploaded evidence and require investigator verification.*'
    )


def answer_investigation_question(investigation: Investigation, question: str) -> dict:
    context = _build_investigation_context(investigation)
    llm_answer = _try_openai_llm(context, question)
    if llm_answer:
        return {
            'answer': llm_answer,
            'mode': 'llm',
            'investigation_id': investigation.id,
        }

    return {
        'answer': _rule_based_forensic_answer(context, question),
        'mode': 'forensic_rule_engine',
        'investigation_id': investigation.id,
    }
