import hashlib
import io
from pathlib import Path
import sys

import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app  # noqa: E402
from config import Config  # noqa: E402
from models import db  # noqa: E402


class TestConfig(Config):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'


@pytest.fixture()
def client(tmp_path):
    TestConfig.UPLOAD_FOLDER = tmp_path / 'uploads'
    TestConfig.REPORTS_FOLDER = tmp_path / 'reports'
    app = create_app(TestConfig)

    with app.app_context():
        db.create_all()
        yield app.test_client()
        db.session.remove()
        db.drop_all()


def register_and_login(client, username='analyst1', email='analyst1@cybertrace.lab', password='StrongPassword123!'):
    resp = client.post('/api/register', json={
        'username': username,
        'email': email,
        'password': password,
        'role': 'analyst',
    })
    assert resp.status_code == 201
    data = resp.get_json()
    return data['token'], data['user']


def test_health_and_auth_flow(client):
    assert client.get('/api/health').status_code == 200
    assert client.get('/api/investigations').status_code == 401

    token, user = register_and_login(client)
    assert user['username'] == 'analyst1'

    headers = {'Authorization': f'Bearer {token}'}
    assert client.get('/api/me', headers=headers).status_code == 200

    # Logout revokes token
    assert client.post('/api/logout', headers=headers).status_code == 200
    assert client.get('/api/me', headers=headers).status_code == 401

    # Re-login succeeds
    login_resp = client.post('/api/login', json={
        'username': 'analyst1',
        'password': 'StrongPassword123!',
    })
    assert login_resp.status_code == 200
    assert 'token' in login_resp.get_json()


def test_security_file_validation_and_rbac_isolation(client):
    token1, _ = register_and_login(client, 'user_one', 'u1@cybertrace.lab')
    token2, _ = register_and_login(client, 'user_two', 'u2@cybertrace.lab')
    h1 = {'Authorization': f'Bearer {token1}'}
    h2 = {'Authorization': f'Bearer {token2}'}

    inv_resp = client.post('/api/investigations', json={
        'title': 'Case Alpha',
        'description': 'RBAC test case',
    }, headers=h1)
    assert inv_resp.status_code == 201
    inv_id = inv_resp.get_json()['investigation']['id']

    # Another analyst must not access Case Alpha
    assert client.get(f'/api/investigations/{inv_id}', headers=h2).status_code == 404

    # Reject disallowed extension
    bad_ext = client.post('/api/evidence/upload', data={
        'investigation_id': str(inv_id),
        'file': (io.BytesIO(b'echo pwned'), 'payload.sh'),
    }, headers=h1, content_type='multipart/form-data')
    assert bad_ext.status_code == 400

    # Reject executable MZ header disguised as .log
    bad_bin = client.post('/api/evidence/upload', data={
        'investigation_id': str(inv_id),
        'file': (io.BytesIO(b'MZ\x90\x00\x03\x00\x00\x00fake_pe'), 'disguised.log'),
    }, headers=h1, content_type='multipart/form-data')
    assert bad_bin.status_code == 400


def test_full_forensic_pipeline_and_demo_mode(client):
    token, _ = register_and_login(client)
    headers = {'Authorization': f'Bearer {token}'}

    # 1. Create Demo Investigation (uses real synthetic dataset + full pipeline)
    demo_resp = client.post('/api/investigations/demo', json={'dataset': 'ssh'}, headers=headers)
    assert demo_resp.status_code == 201
    demo_data = demo_resp.get_json()
    assert demo_data['investigation']['is_demo'] is True
    assert demo_data['analysis']['events_parsed'] >= 15
    assert demo_data['analysis']['detections_found'] >= 4
    inv_id = demo_data['investigation']['id']

    # 2. Verify dashboard stats reflect real DB rows
    stats_resp = client.get('/api/dashboard/stats', headers=headers)
    assert stats_resp.status_code == 200
    summary = stats_resp.get_json()['summary']
    assert summary['total_investigations'] == 1
    assert summary['total_evidence'] == 1
    assert summary['suspicious_events'] >= 4

    # 3. Verify timeline distinguishes observed vs inferred and never claims unverified confirmation
    tl_resp = client.get(f'/api/timeline/{inv_id}', headers=headers)
    assert tl_resp.status_code == 200
    timeline = tl_resp.get_json()['timeline']
    assert len(timeline) >= 4
    assert any(step['observation_type'] == 'observed' for step in timeline)

    analysis_resp = client.get(f'/api/analysis/{inv_id}', headers=headers)
    detections = analysis_resp.get_json()['detections']
    assert all(d['is_confirmed'] is False for d in detections)

    # 4. Verify Attack Graph nodes & edges
    graph_resp = client.get(f'/api/attack-graph/{inv_id}', headers=headers)
    assert graph_resp.status_code == 200
    graph = graph_resp.get_json()
    assert len(graph['nodes']) >= 4
    assert len(graph['edges']) >= 3

    # 5. Verify CyberTrace AI Assistant
    ai_resp = client.post('/api/assistant/chat', json={
        'investigation_id': inv_id,
        'question': 'Why is 185.220.101.47 suspicious?',
    }, headers=headers)
    assert ai_resp.status_code == 200
    assert '185.220.101.47' in ai_resp.get_json()['answer']

    # 6. Verify PDF Report generation & download
    rep_resp = client.post('/api/reports/generate', json={'investigation_id': inv_id}, headers=headers)
    assert rep_resp.status_code == 201
    report_id = rep_resp.get_json()['report']['id']

    pdf_resp = client.get(f'/api/reports/{report_id}', headers=headers)
    assert pdf_resp.status_code == 200
    assert pdf_resp.data.startswith(b'%PDF-')

    # 7. Verify evidence SHA-256 custody check & audit logs
    ev_list = client.get(f'/api/evidence?investigation_id={inv_id}', headers=headers).get_json()['evidences']
    ev_id = ev_list[0]['id']
    ev_detail = client.get(f'/api/evidence/{ev_id}', headers=headers).get_json()
    assert ev_detail['integrity_check']['verified'] is True
    assert len(ev_detail['custody_history']) >= 2

    # 8. Upload custom CSV evidence and verify SHA-256 hash matches exact bytes
    csv_bytes = (
        b'timestamp,source_ip,username,system,action,status,bytes_transferred,resource,details\n'
        b'2026-12-11T03:00:00Z,203.0.113.9,ops_admin,srv-01,privilege_escalation,success,100,/etc/sudoers,Added NOPASSWD\n'
    )
    expected_sha = hashlib.sha256(csv_bytes).hexdigest()
    up_resp = client.post('/api/evidence/upload', data={
        'investigation_id': str(inv_id),
        'file': (io.BytesIO(csv_bytes), 'custom_case.csv'),
    }, headers=headers, content_type='multipart/form-data')
    assert up_resp.status_code == 201
    up_ev = up_resp.get_json()['evidence']
    assert up_ev['sha256_hash'] == expected_sha

    analyze_custom = client.post(f'/api/analyze/{up_ev["id"]}', headers=headers)
    assert analyze_custom.status_code == 200
    assert analyze_custom.get_json()['detections_found'] >= 1
