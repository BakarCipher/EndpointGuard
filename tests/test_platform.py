import os
import tempfile
from pathlib import Path
import uuid

_tmp=tempfile.TemporaryDirectory()
os.environ['DATABASE_URL']='sqlite:///'+str(Path(_tmp.name)/'test.db')
os.environ['DEV_ADMIN_EMAIL']='admin@example.test'
os.environ['DEV_ADMIN_PASSWORD']='test-admin-password-strong'
os.environ['APP_ENV']='development'
os.environ.pop('INITIAL_ADMIN_EMAIL',None)
os.environ.pop('INITIAL_ADMIN_PASSWORD',None)

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from backend.main import app, limits, digest
from backend.database import SessionLocal, User, Session, Token, Event, Endpoint, Rule, Alert, now, engine
from datetime import timedelta

ORIGIN={'origin':'http://localhost:5173'}

@pytest.fixture(scope='session',autouse=True)
def close_database():
    yield
    engine.dispose()
    _tmp.cleanup()

@pytest.fixture
def client():
    limits.clear()
    with TestClient(app) as c: yield c

def login(client,email='admin@example.test',password='test-admin-password-strong'):
    r=client.post('/api/auth/login',json={'email':email,'password':password},headers=ORIGIN)
    assert r.status_code==200,r.text
    return {**ORIGIN,'x-csrf-token':r.json()['csrf']}

def enrolled(client):
    headers=login(client)
    token=client.post('/api/enrollment-tokens',headers=headers).json()['token']
    body={'token':token,'hostname':'test-authorized-host','os':'Linux'}
    r=client.post('/api/agent/enroll',json=body)
    assert r.status_code==200,r.text
    assert client.post('/api/agent/enroll',json=body).status_code==401
    return headers,r.json()

def event(kind,data):return {'event_id':uuid.uuid4().hex,'kind':kind,'data':data}

def test_auth_csrf_rbac_and_sessions(client):
    assert client.get('/api/endpoints').status_code==401
    assert client.post('/api/auth/login',json={'email':'admin@example.test','password':'wrong-password'},headers=ORIGIN).status_code==401
    headers=login(client)
    assert 'HttpOnly' in client.cookies.__repr__() or client.get('/api/auth/me').status_code==200
    assert client.post('/api/enrollment-tokens').status_code==403
    assert client.post('/api/enrollment-tokens',headers={**headers,'origin':'https://evil.test'}).status_code==403
    with SessionLocal() as db:
        if not db.scalar(select(User).where(User.email=='viewer@example.test')):
            from backend.main import passwords
            db.add(User(email='viewer@example.test',password=passwords.hash('viewer-password-strong'),verified=True)); db.commit()
    login(client,'viewer@example.test','viewer-password-strong')
    assert client.get('/api/users').status_code==403
    assert client.get('/api/endpoints').status_code==200
    assert client.get('/api/reports/export').status_code==403

def test_end_to_end_detection_investigation_reports_and_revocation(client):
    headers,identity=enrolled(client)
    auth={'authorization':'Bearer '+identity['agent_token']}
    events=[event('heartbeat',{'cpu':12,'memory':35,'version':'1.0.0'}),event('process',{'pid':101,'ppid':1,'name':'authorized-test','exe':'/tmp/authorized-test','cpu':0,'memory':0,'start_time':123}),event('file',{'path':'/approved/config','action':'modified','sha256':'a'*64,'protected':True})]
    r=client.post('/api/agent/telemetry',json={'events':events},headers=auth)
    assert r.status_code==200,r.text
    assert r.json()['accepted']==3
    assert client.post('/api/agent/telemetry',json={'events':events},headers=auth).json()['accepted']==0
    ep=next(e for e in client.get('/api/endpoints').json() if e['id']==identity['endpoint_id'])
    assert ep['status']=='Online' and ep['health']['cpu']==12
    assert 'token' not in ep
    findings=[a for a in client.get('/api/alerts').json() if a['endpoint_id']==ep['id']]
    assert len(findings)==2
    alert=findings[0]
    assert alert['evidence'] and alert['confidence']=='Heuristic indicator'
    detail=client.get(f"/api/alerts/{alert['id']}").json()
    assert len(detail['evidence'])>=1
    assert client.patch(f"/api/alerts/{alert['id']}",json={'status':'Investigating','assigned_to':None},headers=headers).status_code==200
    assert client.post(f"/api/alerts/{alert['id']}/notes",json={'text':'Reviewed observed evidence; authorized exercise.'},headers=headers).status_code==200
    assert client.get(f"/api/alerts/{alert['id']}").json()['notes']
    for report in client.get('/api/reports').json():
        r=client.get('/api/reports/export',params={'report_type':report,'format':'pdf'})
        assert r.status_code==200 and r.content.startswith(b'%PDF'),r.text[:200]
        r=client.get('/api/reports/export',params={'report_type':report,'format':'csv'})
        assert r.status_code==200 and b'subject' in r.content
    assert client.post(f"/api/endpoints/{ep['id']}/revoke",headers=headers).status_code==200
    assert client.post('/api/agent/telemetry',json={'events':events},headers=auth).status_code==401

def test_threshold_suppression_ioc_rotation_and_validation(client):
    headers,identity=enrolled(client); auth={'authorization':'Bearer '+identity['agent_token']}
    def send(events):return client.post('/api/agent/telemetry',json={'events':events},headers=auth)
    assert send([event('heartbeat',{'password':'forbidden'})]).status_code==422
    assert client.post('/api/agent/telemetry',json={'events':[]},headers=auth).status_code==422
    for _ in range(4): assert send([event('authentication',{'outcome':'failure','source':'test'})]).status_code==200
    findings=lambda:[a for a in client.get('/api/alerts').json() if a['endpoint_id']==identity['endpoint_id'] and a['title']=='Repeated failed authentication']
    assert not findings()
    send([event('authentication',{'outcome':'failure'})]); assert len(findings())==1
    send([event('authentication',{'outcome':'failure'})]); assert len(findings())==1
    assert client.post('/api/indicators',json={'kind':'ip','value':'192.0.2.42','source':'local test','confidence':90,'expires':(now()+timedelta(days=1)).isoformat()},headers=headers).status_code==200
    send([event('network',{'remote_ip':'192.0.2.42','remote_port':443,'pid':101})])
    assert any(a['title']=='IOC match: 192.0.2.42' for a in client.get('/api/alerts').json())
    rotated=client.post('/api/agent/rotate-token',headers=auth)
    assert rotated.status_code==200
    assert send([event('heartbeat',{'cpu':1})]).status_code==401
    assert client.post('/api/agent/telemetry',json={'events':[event('heartbeat',{'cpu':1})]},headers={'authorization':'Bearer '+rotated.json()['agent_token']}).status_code==200
    bad={'name':'unsafe','conditions':{'kind':'process','field':'exe','op':'exec','value':'import os'}}
    assert client.post('/api/rules',json=bad,headers=headers).status_code==422
    custom={**bad,'conditions':{'kind':'process','field':'exe','op':'contains_any','value':['/tmp/']}}
    r=client.post('/api/rules',json=custom,headers=headers); assert r.status_code==200
    assert client.post(f"/api/rules/{r.json()['id']}/test",headers=headers).status_code==200
    assert client.delete(f"/api/rules/{r.json()['id']}",headers=headers).status_code==200

def test_production_registration_requires_opt_in(client, monkeypatch):
    import backend.main as api

    monkeypatch.setattr(api, 'production', True)
    monkeypatch.delenv('ALLOW_PUBLIC_REGISTRATION', raising=False)
    body = {'email': 'new-viewer@example.test', 'password': 'new-password-strong'}
    assert client.post('/api/auth/register', json=body, headers=ORIGIN).status_code == 403

    monkeypatch.setenv('ALLOW_PUBLIC_REGISTRATION', 'true')
    monkeypatch.setattr(api, 'send_token', lambda *args: None)
    assert client.post('/api/auth/register', json=body, headers=ORIGIN).status_code == 200

def test_verification_password_reset_and_persistence(client):
    email=f'{uuid.uuid4().hex}@example.test'
    assert client.post('/api/auth/register',json={'email':email,'password':'new-password-strong'},headers=ORIGIN).status_code==200
    assert client.post('/api/auth/login',json={'email':email,'password':'new-password-strong'},headers=ORIGIN).status_code==401
    # Exercise actual mail-token lifecycle without reading private development files.
    raw=uuid.uuid4().hex
    with SessionLocal() as db:
        u=db.scalar(select(User).where(User.email==email)); db.add(Token(id=digest(raw),kind='verify',user_id=u.id,expires=now()+timedelta(minutes=5)));db.commit()
    assert client.post('/api/auth/verify-email',json={'token':raw},headers=ORIGIN).status_code==200
    assert client.post('/api/auth/verify-email',json={'token':raw},headers=ORIGIN).status_code==400
    login(client,email,'new-password-strong')
    with SessionLocal() as db:
        u=db.scalar(select(User).where(User.email==email)); db.add(Token(id=digest(raw),kind='reset',user_id=u.id,expires=now()+timedelta(minutes=5)));db.commit()
    assert client.post('/api/auth/reset-password',json={'token':raw,'password':'changed-password-strong'},headers=ORIGIN).status_code==200
    assert client.get('/api/auth/me').status_code==401
    login(client,email,'changed-password-strong')
    with SessionLocal() as db: assert db.scalar(select(User).where(User.email==email)).verified

def test_offline_status_and_admin_controls(client):
    headers,identity=enrolled(client)
    with SessionLocal() as db:
        e=db.get(Endpoint,identity['endpoint_id']); e.last_seen=now()-timedelta(minutes=10); db.commit()
    assert next(e for e in client.get('/api/endpoints').json() if e['id']==identity['endpoint_id'])['status']=='Offline'
    assert client.put('/api/settings',json={'retention_days':0},headers=headers).status_code==422
    assert client.put('/api/settings',json={'retention_days':7},headers=headers).status_code==200
    assert client.get('/api/settings').json()['retention_days']==7
    assert client.get('/api/health').json()['database']=='reachable'
    assert client.get('/api/audit').json()
    uid=client.get('/api/auth/me').json()['user']['id']
    assert client.patch(f'/api/users/{uid}',json={'role':'VIEWER','blocked':True},headers=headers).status_code==422
    assert client.post('/api/auth/logout',headers=headers).status_code==200
    assert client.get('/api/auth/me').status_code==401

def test_staff_creation_blocking_and_revocation(client):
    headers=login(client)
    email=f'staff-{uuid.uuid4().hex}@example.test'
    r=client.post('/api/users',json={'email':email,'password':'staff-password-strong','role':'SOC_ANALYST'},headers=headers)
    assert r.status_code==200,r.text
    uid=r.json()['id']
    with SessionLocal() as db:
        u=db.get(User,uid);u.verified=True;db.commit()
    staff_headers=login(client,email,'staff-password-strong')
    staff_cookie=client.cookies.get('eg_session')
    assert client.get('/api/users').status_code==403
    assert client.get('/api/staff').status_code==200
    assert client.post('/api/enrollment-tokens',headers=staff_headers).status_code==403
    headers=login(client)
    assert client.patch(f'/api/users/{uid}',json={'role':'SOC_MANAGER','blocked':True},headers=headers).status_code==200
    with SessionLocal() as db: assert db.get(Session,digest(staff_cookie)) is None
    assert client.post('/api/auth/login',json={'email':email,'password':'staff-password-strong'},headers=ORIGIN).status_code==401
    assert client.patch(f'/api/users/{uid}',json={'role':'SOC_MANAGER','blocked':False},headers=headers).status_code==200
    login(client,email,'staff-password-strong')
    assert client.get('/api/auth/me').json()['user']['role']=='SOC_MANAGER'

def test_initial_admin_seed_and_mandatory_password_change(client,monkeypatch):
    from backend.seeding import seed_initial_admin
    from backend.main import passwords
    email=f'bootstrap-{uuid.uuid4().hex}@example.test'
    initial='bootstrap-password-strong'
    monkeypatch.setenv('INITIAL_ADMIN_EMAIL',email)
    monkeypatch.setenv('INITIAL_ADMIN_PASSWORD',initial)
    with SessionLocal() as db:
        u=seed_initial_admin(db);db.commit();uid=u.id;original_hash=u.password
        assert u.verified and not u.blocked and u.role=='SUPER_ADMIN' and u.must_change_password
        assert original_hash.startswith('$argon2id$') and initial not in original_hash
        assert passwords.verify(original_hash,initial)
        assert seed_initial_admin(db).id==uid
        db.commit()
        assert len(list(db.scalars(select(User).where(User.email==email))))==1
        assert db.get(User,uid).password==original_hash
    headers=login(client,email,initial)
    old_cookie=client.cookies.get('eg_session')
    assert client.get('/api/auth/me').json()['user']['must_change_password']
    assert client.get('/api/users').status_code==403
    assert client.get('/api/endpoints').status_code==403
    assert client.post('/api/enrollment-tokens',headers=headers).status_code==403
    body={'current_password':initial,'new_password':'private-new-password-strong'}
    assert client.post('/api/auth/change-password',json=body).status_code==403
    assert client.post('/api/auth/change-password',headers=headers,json={**body,'current_password':'incorrect'}).status_code==400
    assert client.post('/api/auth/change-password',headers=headers,json={**body,'new_password':initial}).status_code==422
    r=client.post('/api/auth/change-password',headers=headers,json=body)
    assert r.status_code==200,r.text
    assert not r.json()['user']['must_change_password']
    assert client.cookies.get('eg_session')!=old_cookie
    assert client.get('/api/users').status_code==200
    with SessionLocal() as db:
        assert db.get(Session,digest(old_cookie)) is None
        # Restarting with the old environment secret must not reset the password.
        u=seed_initial_admin(db);db.commit()
        assert not u.must_change_password and passwords.verify(u.password,body['new_password'])
    assert client.post('/api/auth/login',headers=ORIGIN,json={'email':email,'password':initial}).status_code==401
    login(client,email,body['new_password'])
