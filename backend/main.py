import asyncio
import csv
import hashlib
import io
import ipaddress
import json
import os
import re
import secrets
import smtplib
import ssl
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from typing import Literal
from xml.sax.saxutils import escape

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from fastapi import FastAPI, Depends, HTTPException, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import select, func, delete
from .database import *
from .detection import BUILTINS, matches, detect
from .seeding import seed_initial_admin

passwords = PasswordHasher()
ROLES = ['SUPER_ADMIN', 'SOC_MANAGER', 'SOC_ANALYST', 'VIEWER']
production = os.getenv('APP_ENV', 'development') == 'production'
origin = os.getenv('PUBLIC_URL', 'http://localhost:5173').rstrip('/')
limits = defaultdict(deque)

def digest(value): return hashlib.sha256(value.encode()).hexdigest()
def fail(code, message): raise HTTPException(code, message)
def serial(obj):
    result = {c.name: getattr(obj, c.name) for c in obj.__table__.columns}
    for key in ('password','token','csrf'): result.pop(key, None)
    return result

def db_session():
    with SessionLocal() as db:
        yield db

def audit(db, actor, action, detail=''):
    db.add(Audit(actor=actor, action=action, detail=str(detail)[:2000]))

def rate(key, count=20, seconds=60):
    t = time.monotonic()
    bucket = limits[key]
    while bucket and bucket[0] < t-seconds: bucket.popleft()
    if len(bucket) >= count: fail(429, 'Too many requests. Try again later.')
    bucket.append(t)
    if len(limits) > 10000:
        for k in list(limits):
            if not limits[k] or limits[k][-1] < t-3600: limits.pop(k, None)

def current(request: Request, db=Depends(db_session)):
    raw = request.cookies.get('eg_session', '')
    session = db.get(Session, digest(raw))
    if not session or session.expires < now(): fail(401, 'Sign in required')
    user = db.get(User, session.user_id)
    if not user or user.blocked or not user.verified: fail(401, 'Account unavailable')
    if user.must_change_password and request.url.path not in ('/api/auth/me','/api/auth/change-password','/api/auth/logout'):
        fail(403, 'Change your initial password before accessing the workspace')
    if request.method not in ('GET','HEAD','OPTIONS'):
        if request.headers.get('origin') != origin: fail(403, 'Invalid request origin')
        if not secrets.compare_digest(request.headers.get('x-csrf-token', ''), session.csrf): fail(403, 'Invalid CSRF token')
    request.state.session = session
    return user

def allowed(*roles):
    def check(user=Depends(current)):
        if user.role not in roles: fail(403, 'Insufficient permissions')
        return user
    return check

admin = allowed('SUPER_ADMIN')
manager = allowed('SUPER_ADMIN','SOC_MANAGER')
analyst = allowed('SUPER_ADMIN','SOC_MANAGER','SOC_ANALYST')

def agent_auth(request: Request, db=Depends(db_session)):
    bearer = request.headers.get('authorization', '')
    endpoint = db.scalar(select(Endpoint).where(Endpoint.token == digest(bearer.removeprefix('Bearer ')))) if bearer.startswith('Bearer ') else None
    if not endpoint or endpoint.revoked: fail(401, 'Agent credentials invalid or revoked')
    rate(f'agent:{endpoint.id}', 120)
    return endpoint

async def maintenance():
    while True:
        await asyncio.sleep(30)
        try:
            with SessionLocal() as db:
                cutoff = now()-timedelta(seconds=180)
                for endpoint in db.scalars(select(Endpoint).where(Endpoint.revoked == False, Endpoint.last_seen < cutoff)):
                    recent = db.scalar(select(Event).where(Event.endpoint_id == endpoint.id, Event.kind == 'agent_health', Event.time >= now()-timedelta(minutes=15)))
                    if not recent:
                        event = Event(endpoint_id=endpoint.id, event_id=secrets.token_hex(16), kind='agent_health', data={'action':'heartbeat_lost','last_seen':endpoint.last_seen.isoformat()})
                        db.add(event); db.flush(); detect(db,event)
                retention = db.get(Setting, 'retention_days')
                db.execute(delete(Event).where(Event.time < now()-timedelta(days=retention.value if retention else 30)))
                db.execute(delete(Session).where(Session.expires < now()))
                db.execute(delete(Token).where(Token.expires < now()))
                db.commit()
        except Exception:
            import logging
            logging.exception('Maintenance failed; retrying next cycle')

@asynccontextmanager
async def lifespan(app):
    if production and (not origin.startswith('https://') or not os.getenv('SMTP_HOST')):
        raise RuntimeError('Production requires HTTPS PUBLIC_URL and SMTP_HOST')
    # Production schema changes are applied with Alembic before startup.
    if not production: Base.metadata.create_all(engine)
    with SessionLocal() as db:
        seed_initial_admin(db)
        if not db.scalar(select(Rule.id).limit(1)):
            for name,severity,conditions,threshold,mitre in BUILTINS:
                db.add(Rule(name=name,description='Suspicious indicator requiring analyst review.',severity=severity,conditions=conditions,threshold=threshold,mitre=mitre))
        email, password = os.getenv('DEV_ADMIN_EMAIL'), os.getenv('DEV_ADMIN_PASSWORD')
        if not production and email and password and not db.scalar(select(User).where(User.email == email.lower())):
            if len(password) < 14: raise RuntimeError('Development admin password requires at least 14 characters')
            db.add(User(email=email.lower(),password=passwords.hash(password),role='SUPER_ADMIN',verified=True))
        db.commit()
    task = asyncio.create_task(maintenance())
    yield
    task.cancel()
    try: await task
    except asyncio.CancelledError: pass

app = FastAPI(title='BakarCipher EndpointGuard', lifespan=lifespan)

@app.middleware('http')
async def security_headers(request, call_next):
    if request.headers.get('content-length', '').isdigit() and int(request.headers['content-length']) > 2_000_000:
        return Response('Request too large',status_code=413)
    # Bound bodies even when the client omits Content-Length.
    if request.method in ('POST','PATCH','PUT'):
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > 2_000_000: return Response('Request too large',status_code=413)
        request._body = bytes(body)
    response = await call_next(request)
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'same-origin'
    response.headers['Cache-Control'] = 'no-store'
    if production: response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    if production: response.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    return response

class Credentials(BaseModel):
    email: str = Field(min_length=3,max_length=254,pattern=r'^[^\s@]+@[^\s@]+\.[^\s@]+$')
    password: str = Field(min_length=12,max_length=128)

def auth_origin(request):
    if request.headers.get('origin') != origin: fail(403, 'Invalid request origin')
    rate(f'auth:{request.client.host}', 15, 300)

def send_token(db, user, kind):
    raw = secrets.token_urlsafe(32)
    db.add(Token(id=digest(raw),kind=kind,user_id=user.id,expires=now()+timedelta(minutes=30)))
    path = '/reset-password' if kind == 'reset' else '/verify-email'
    link = f'{origin}{path}?token={raw}'
    if os.getenv('SMTP_HOST'):
        msg = EmailMessage(); msg['Subject'] = f'EndpointGuard: {kind}'; msg['From'] = os.getenv('SMTP_FROM','endpointguard@localhost'); msg['To'] = user.email
        msg.set_content(f'Use this link within 30 minutes: {link}\nIf you did not request this, ignore it.')
        with smtplib.SMTP(os.environ['SMTP_HOST'], int(os.getenv('SMTP_PORT','587')),timeout=15) as smtp:
            tls=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); tls.load_default_certs()
            smtp.starttls(context=tls)
            if os.getenv('SMTP_USER'): smtp.login(os.environ['SMTP_USER'],os.environ['SMTP_PASSWORD'])
            smtp.send_message(msg)
    elif not production:
        # Explicit development outbox; never sent to an API response or browser.
        from pathlib import Path
        outbox = Path('dev-outbox'); outbox.mkdir(mode=0o700,exist_ok=True)
        message_path=outbox / f'{secrets.token_hex(8)}.txt'
        with message_path.open('x',encoding='utf-8') as message:
            if os.name!='nt': os.chmod(message_path,0o600)
            message.write(f'To: {user.email}\n{link}')
    else: fail(503,'Email delivery unavailable')

@app.post('/api/auth/register')
def register(body: Credentials, request: Request, db=Depends(db_session)):
    auth_origin(request)
    if production and os.getenv('ALLOW_PUBLIC_REGISTRATION') != 'true':
        fail(403, 'Public registration is disabled. Contact your administrator.')
    if not db.scalar(select(User).where(User.email == body.email.lower())):
        user = User(email=body.email.lower(), password=passwords.hash(body.password)); db.add(user); db.flush()
        send_token(db,user,'verify'); audit(db,body.email,'register'); db.commit()
    return {'message':'If eligible, a verification link has been sent. Development: check dev-outbox.'}

@app.post('/api/auth/login')
def login(body: Credentials, request: Request, response: Response, db=Depends(db_session)):
    auth_origin(request)
    user = db.scalar(select(User).where(User.email == body.email.lower()))
    try:
        passwords.verify(user.password if user else passwords.hash('dummy-password-value'),body.password)
    except VerificationError: fail(401,'Invalid credentials')
    if not user or user.blocked or not user.verified: fail(401,'Invalid credentials or unverified account')
    raw, csrf = secrets.token_urlsafe(32),secrets.token_urlsafe(32)
    db.add(Session(id=digest(raw),user_id=user.id,csrf=csrf,expires=now()+timedelta(hours=8)))
    audit(db,user.email,'login'); db.commit()
    response.set_cookie('eg_session',raw,httponly=True,secure=production,samesite='strict',max_age=28800,path='/')
    return {'user':serial(user),'csrf':csrf}

@app.get('/api/auth/me')
def me(request: Request, user=Depends(current)): return {'user':serial(user),'csrf':request.state.session.csrf}

class PasswordChange(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=12, max_length=128)

@app.post('/api/auth/change-password')
def change_password(body:PasswordChange, request:Request, response:Response, user=Depends(current), db=Depends(db_session)):
    rate(f'password-change:{user.id}', 5, 300)
    try:
        passwords.verify(user.password, body.current_password)
    except VerificationError:
        fail(400, 'Current password is incorrect')
    if body.current_password == body.new_password:
        fail(422, 'Choose a different password from your initial password')
    user.password = passwords.hash(body.new_password)
    user.must_change_password = False
    db.execute(delete(Session).where(Session.user_id == user.id))
    # Revoke every old session and rotate this browser's cookie and CSRF token.
    raw, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    db.add(Session(id=digest(raw), user_id=user.id, csrf=csrf, expires=now()+timedelta(hours=8)))
    audit(db,user.email,'change password')
    db.commit()
    response.set_cookie('eg_session',raw,httponly=True,secure=production,samesite='strict',max_age=28800,path='/')
    return {'user':serial(user),'csrf':csrf}

@app.post('/api/auth/logout')
def logout(request: Request,response:Response,user=Depends(current),db=Depends(db_session)):
    db.execute(delete(Session).where(Session.id == request.state.session.id)); db.commit(); response.delete_cookie('eg_session'); return {'ok':True}

class EmailBody(BaseModel):
    email: str = Field(max_length=254)

@app.post('/api/auth/forgot-password')
def forgot(body:EmailBody,request:Request,db=Depends(db_session)):
    auth_origin(request)
    user = db.scalar(select(User).where(User.email == body.email.lower()))
    if user: send_token(db,user,'reset'); db.commit()
    return {'message':'If the account exists, a reset link has been sent. Development: check dev-outbox.'}

class Redeem(BaseModel):
    token: str = Field(max_length=128)
    password: str = Field(default='',max_length=128)

@app.post('/api/auth/verify-email')
@app.post('/api/auth/reset-password')
def redeem(body:Redeem,request:Request,db=Depends(db_session)):
    auth_origin(request)
    kind = 'reset' if request.url.path.endswith('reset-password') else 'verify'
    user_id = db.execute(delete(Token).where(
        Token.id == digest(body.token), Token.kind == kind, Token.expires > now()
    ).returning(Token.user_id)).scalar_one_or_none()
    if user_id is None: fail(400,'Invalid or expired link')
    user = db.get(User,user_id)
    if kind == 'reset':
        if len(body.password) < 12: fail(422,'Password requires at least 12 characters')
        user.password = passwords.hash(body.password)
        if user.must_change_password:
            fail(403, 'Sign in and change your initial password to activate administrative access')
        db.execute(delete(Session).where(Session.user_id == user.id))
    else: user.verified = True
    db.execute(delete(Token).where(Token.user_id == user.id, Token.kind == kind))
    audit(db,user.email,kind); db.commit(); return {'message':'Account updated. You can now sign in.'}

@app.post('/api/enrollment-tokens')
def enrollment(user=Depends(manager), db=Depends(db_session)):
    raw = secrets.token_urlsafe(32)
    db.add(Token(id=digest(raw),kind='enrollment',expires=now()+timedelta(minutes=15)))
    audit(db,user.email,'create enrollment token'); db.commit()
    return {'token':raw,'expires_in':900,'single_use':True}

class Enrollment(BaseModel):
    token: str = Field(max_length=128)
    hostname: str = Field(min_length=1,max_length=255)
    os: str = Field(min_length=1,max_length=255)
    version: str = Field(default='1.0.0',max_length=30)

@app.post('/api/agent/enroll')
def enroll(body:Enrollment,request:Request,db=Depends(db_session)):
    rate(f'enroll:{request.client.host}',10,300)
    # Conditional DELETE ensures only one transaction can redeem a token.
    result = db.execute(delete(Token).where(Token.id == digest(body.token),Token.kind == 'enrollment',Token.expires > now()))
    if result.rowcount != 1: fail(401,'Invalid or expired enrollment token')
    raw = secrets.token_urlsafe(48)
    endpoint = Endpoint(hostname=body.hostname,os=body.os,version=body.version,token=digest(raw),ip=request.client.host)
    db.add(endpoint); db.flush(); audit(db,f'endpoint:{endpoint.id}','enroll'); db.commit()
    return {'endpoint_id':endpoint.id,'agent_token':raw}

class TelemetryEvent(BaseModel):
    event_id: str = Field(min_length=16,max_length=64,pattern=r'^[a-zA-Z0-9-]+$')
    kind: Literal['heartbeat','process','process_stop','network','file','authentication','system']
    data: dict
    observed_at: datetime | None = None

class Batch(BaseModel):
    events: list[TelemetryEvent] = Field(min_length=1,max_length=250)

ALLOWED_FIELDS = {
 'heartbeat':{'cpu','memory','version','dropped_events'},
 'process':{'pid','ppid','name','exe','start_time','cpu','memory','parent_name','suspicious_parent_child','privileged_unexpected'},
 'process_stop':{'pid','name'},
 'network':{'pid','remote_ip','remote_port','local_ip','local_port','status','domain','unexpected'},
 'file':{'path','action','sha256','previous_sha256','protected','persistence'},
 'authentication':{'outcome','source','event_code'},
 'system':{'action','source','event_code'},
}

@app.post('/api/agent/telemetry')
def ingest(body:Batch,request:Request,endpoint=Depends(agent_auth),db=Depends(db_session)):
    accepted = 0
    for item in body.events:
        if len(json.dumps(item.data)) > 16000: fail(422,'Event exceeds size limit')
        if set(item.data) - ALLOWED_FIELDS[item.kind]: fail(422,'Unapproved telemetry fields')
        if db.scalar(select(Event.id).where(Event.event_id == item.event_id)): continue
        observed = item.observed_at.astimezone(timezone.utc).replace(tzinfo=None) if item.observed_at and item.observed_at.tzinfo else item.observed_at or now()
        if observed > now()+timedelta(minutes=5) or observed < now()-timedelta(days=30): fail(422,'Observation timestamp outside accepted 30-day window')
        event = Event(endpoint_id=endpoint.id,event_id=item.event_id,kind=item.kind,data=item.data,time=observed)
        db.add(event); db.flush(); accepted += 1
        if item.kind == 'heartbeat':
            endpoint.last_seen = now(); endpoint.health = item.data; endpoint.ip = request.client.host
        detect(db,event)
    db.commit()
    return {'accepted':accepted}

@app.post('/api/agent/rotate-token')
def rotate(endpoint=Depends(agent_auth),db=Depends(db_session)):
    raw = secrets.token_urlsafe(48); endpoint.token = digest(raw); audit(db,f'endpoint:{endpoint.id}','rotate token'); db.commit(); return {'agent_token':raw}

@app.get('/api/endpoints')
def endpoints(user=Depends(current),db=Depends(db_session)):
    return [{**serial(e),'status':'Revoked' if e.revoked else 'Online' if e.last_seen and e.last_seen > now()-timedelta(seconds=180) else 'Offline'} for e in db.scalars(select(Endpoint).order_by(Endpoint.id.desc()).limit(1000))]

@app.post('/api/endpoints/{endpoint_id}/revoke')
def revoke_endpoint(endpoint_id:int,user=Depends(manager),db=Depends(db_session)):
    e = db.get(Endpoint,endpoint_id)
    if not e: fail(404,'Endpoint not found')
    e.revoked=True; audit(db,user.email,'revoke endpoint',endpoint_id); db.commit(); return {'ok':True}

@app.get('/api/events')
def events(kind:str|None=None,endpoint_id:int|None=None,after:int=0,limit:int=200,user=Depends(current),db=Depends(db_session)):
    query=select(Event).where(Event.id > after)
    if kind: query=query.where(Event.kind==kind)
    if endpoint_id: query=query.where(Event.endpoint_id==endpoint_id)
    return [serial(e) for e in db.scalars(query.order_by(Event.id.desc()).limit(max(1,min(limit,500))))]

@app.get('/api/processes')
def processes(endpoint_id:int|None=None,user=Depends(current),db=Depends(db_session)):
    query=select(Event).where(Event.kind.in_(['process','process_stop']))
    if endpoint_id: query=query.where(Event.endpoint_id==endpoint_id)
    latest={}
    for event in db.scalars(query.order_by(Event.id.desc()).limit(10000)):
        key=(event.endpoint_id,str(event.data.get('pid')))
        if key not in latest: latest[key]=event
    return [serial(e) for e in latest.values() if e.kind=='process']

@app.get('/api/overview')
def overview(user=Depends(current),db=Depends(db_session)):
    count=lambda model,*where:db.scalar(select(func.count()).select_from(model).where(*where))
    recent=now()-timedelta(hours=24)
    hourly=[]
    for hours in range(23,-1,-1):
        start=now().replace(minute=0,second=0,microsecond=0)-timedelta(hours=hours)
        hourly.append({'hour':start.strftime('%H:00'),'events':count(Event,Event.time>=start,Event.time<start+timedelta(hours=1))})
    trends=[]
    for days in range(6,-1,-1):
        start=now().replace(hour=0,minute=0,second=0,microsecond=0)-timedelta(days=days)
        trends.append({'day':start.strftime('%a'),'alerts':count(Alert,Alert.time>=start,Alert.time<start+timedelta(days=1))})
    activity=defaultdict(int)
    for data in db.scalars(select(Event.data).where(Event.kind=='process',Event.time>=recent).order_by(Event.id.desc()).limit(10000)):
        name=data.get('name')
        if isinstance(name,str): activity[name[:60]]+=1
    return {'total_endpoints':count(Endpoint),'online':count(Endpoint,Endpoint.revoked==False,Endpoint.last_seen>now()-timedelta(seconds=180)),
      'active_alerts':count(Alert,Alert.status.notin_(['Resolved','False Positive'])),'critical_findings':count(Alert,Alert.severity=='critical',Alert.status.notin_(['Resolved','False Positive'])),
      'suspicious_processes':count(Alert,Alert.rule_id.in_(select(Rule.id).where(Rule.conditions['kind'].as_string()=='process'))),
      'file_changes':count(Event,Event.kind=='file',Event.time>=recent),'events_24h':count(Event,Event.time>=recent),'rules_enabled':count(Rule,Rule.enabled==True),
      'hourly':hourly,'trends':trends,'process_activity':[{'name':name,'observations':n} for name,n in sorted(activity.items(),key=lambda pair:pair[1],reverse=True)[:6]],'severity':[{'name':s,'value':count(Alert,Alert.severity==s)} for s in ['critical','high','medium','low']],
      'statuses':[{'name':s,'value':count(Alert,Alert.status==s)} for s in ['New','Investigating','Escalated','Resolved','False Positive']]}

class RuleBody(BaseModel):
    name:str=Field(min_length=1,max_length=150)
    description:str=Field(default='',max_length=2000)
    severity:Literal['low','medium','high','critical']='medium'
    enabled:bool=True
    conditions:dict
    threshold:int=Field(default=1,ge=1,le=1000)
    window:int=Field(default=300,ge=1,le=86400)
    suppression:int=Field(default=900,ge=1,le=604800)
    mitre:str=Field(default='',max_length=40)

def validate_rule(body):
    c=body.conditions
    if set(c)!={'kind','field','op','value'} or c.get('kind') not in {*ALLOWED_FIELDS,'agent_health'} or c.get('op') not in ('eq','contains_any'): fail(422,'Invalid structured condition')
    if c['field'] not in (ALLOWED_FIELDS.get(c['kind']) or {'action','last_seen'}): fail(422,'Unapproved rule field')
    if c['op']=='contains_any' and (not isinstance(c['value'],list) or not 1<=len(c['value'])<=20 or any(not isinstance(v,str) or len(v)>255 for v in c['value'])): fail(422,'contains_any requires 1–20 short strings')

@app.get('/api/rules')
def rules(user=Depends(current),db=Depends(db_session)): return [serial(r) for r in db.scalars(select(Rule).order_by(Rule.id))]

@app.post('/api/rules')
def create_rule(body:RuleBody,user=Depends(manager),db=Depends(db_session)):
    validate_rule(body); rule=Rule(**body.model_dump()); db.add(rule); audit(db,user.email,'create rule',body.name); db.commit(); return serial(rule)

@app.put('/api/rules/{rule_id}')
def update_rule(rule_id:int,body:RuleBody,user=Depends(manager),db=Depends(db_session)):
    validate_rule(body); rule=db.get(Rule,rule_id)
    if not rule: fail(404,'Rule not found')
    for k,v in body.model_dump().items(): setattr(rule,k,v)
    audit(db,user.email,'update rule',rule_id); db.commit(); return serial(rule)

@app.delete('/api/rules/{rule_id}')
def delete_rule(rule_id:int,user=Depends(manager),db=Depends(db_session)):
    rule=db.get(Rule,rule_id)
    if not rule: fail(404,'Rule not found')
    db.query(Alert).filter(Alert.rule_id==rule_id).update({'rule_id':None}); db.delete(rule); audit(db,user.email,'delete rule',rule_id); db.commit(); return {'ok':True}

@app.post('/api/rules/{rule_id}/test')
def test_rule(rule_id:int,user=Depends(analyst),db=Depends(db_session)):
    rule=db.get(Rule,rule_id)
    if not rule: fail(404,'Rule not found')
    stored=list(db.scalars(select(Event).order_by(Event.id.desc()).limit(5000)))
    return {'examined':len(stored),'matching_event_ids':[e.id for e in stored if matches(rule,e)],'note':'Condition matches only; live thresholds and suppression apply during ingestion.'}

@app.get('/api/alerts')
def alerts(user=Depends(current),db=Depends(db_session)): return [serial(a) for a in db.scalars(select(Alert).order_by(Alert.id.desc()).limit(500))]

@app.get('/api/alerts/{alert_id}')
def investigation(alert_id:int,user=Depends(current),db=Depends(db_session)):
    alert=db.get(Alert,alert_id)
    if not alert: fail(404,'Alert not found')
    return {'alert':serial(alert),'notes':[serial(n) for n in db.scalars(select(Note).where(Note.alert_id==alert_id).order_by(Note.id))],
      'evidence':[serial(e) for e in db.scalars(select(Event).where(Event.id.in_(alert.evidence)))],
      'related':[serial(e) for e in db.scalars(select(Event).where(Event.endpoint_id==alert.endpoint_id,Event.time>=alert.time-timedelta(minutes=10),Event.time<=alert.time+timedelta(minutes=10)).order_by(Event.id).limit(300))]}

class AlertUpdate(BaseModel):
    status:Literal['New','Investigating','Escalated','Resolved','False Positive']
    assigned_to:int|None=None

@app.patch('/api/alerts/{alert_id}')
def update_alert(alert_id:int,body:AlertUpdate,user=Depends(analyst),db=Depends(db_session)):
    alert=db.get(Alert,alert_id)
    if not alert: fail(404,'Alert not found')
    if body.assigned_to:
        assignee=db.get(User,body.assigned_to)
        if not assignee or assignee.blocked or assignee.role=='VIEWER': fail(422,'Assignee must be an active analyst')
    alert.status=body.status; alert.assigned_to=body.assigned_to
    audit(db,user.email,'update investigation',f'{alert_id}: {body.status} assigned {body.assigned_to}'); db.commit(); return serial(alert)

class NoteBody(BaseModel):
    text:str=Field(min_length=1,max_length=5000)

@app.post('/api/alerts/{alert_id}/notes')
def note(alert_id:int,body:NoteBody,user=Depends(analyst),db=Depends(db_session)):
    if not db.get(Alert,alert_id): fail(404,'Alert not found')
    n=Note(alert_id=alert_id,user_id=user.id,text=body.text); db.add(n); audit(db,user.email,'add analyst note',alert_id); db.commit(); return serial(n)

class IOCBody(BaseModel):
    kind:Literal['ip','domain','sha256']
    value:str=Field(min_length=1,max_length=255)
    source:str=Field(min_length=1,max_length=255)
    confidence:int=Field(ge=0,le=100)
    expires:datetime

@app.get('/api/indicators')
def indicators(user=Depends(current),db=Depends(db_session)): return [serial(i) for i in db.scalars(select(Indicator).order_by(Indicator.id.desc()).limit(2000))]

@app.post('/api/indicators')
def add_indicator(body:IOCBody,user=Depends(manager),db=Depends(db_session)):
    if body.kind=='ip':
        try: ipaddress.ip_address(body.value)
        except ValueError: fail(422,'Invalid IP address')
    if body.kind=='sha256' and not re.fullmatch('[0-9a-fA-F]{64}',body.value): fail(422,'Invalid SHA-256')
    if body.kind=='domain' and not re.fullmatch(r'(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}',body.value): fail(422,'Invalid domain')
    values=body.model_dump(); values['expires']=body.expires.replace(tzinfo=None)
    if values['expires']<=now(): fail(422,'Expiration must be in the future')
    i=Indicator(**values); db.add(i); audit(db,user.email,'import indicator',body.value); db.commit(); return serial(i)

@app.delete('/api/indicators/{indicator_id}')
def delete_indicator(indicator_id:int,user=Depends(manager),db=Depends(db_session)):
    db.execute(delete(Indicator).where(Indicator.id==indicator_id)); audit(db,user.email,'delete indicator',indicator_id); db.commit(); return {'ok':True}

@app.get('/api/staff')
def staff(user=Depends(analyst),db=Depends(db_session)):
    return [{'id':u.id,'email':u.email,'role':u.role} for u in db.scalars(select(User).where(User.blocked==False,User.role!='VIEWER'))]

@app.get('/api/users')
def users(user=Depends(admin),db=Depends(db_session)): return [serial(u) for u in db.scalars(select(User).limit(1000))]

class StaffBody(Credentials):
    role:Literal['SUPER_ADMIN','SOC_MANAGER','SOC_ANALYST','VIEWER']='SOC_ANALYST'

@app.post('/api/users')
def create_staff(body:StaffBody,user=Depends(admin),db=Depends(db_session)):
    if db.scalar(select(User).where(User.email==body.email.lower())): fail(409,'Email already registered')
    u=User(email=body.email.lower(),password=passwords.hash(body.password),role=body.role); db.add(u); db.flush(); send_token(db,u,'verify'); audit(db,user.email,'create staff',u.email); db.commit(); return serial(u)

class UserUpdate(BaseModel):
    role:Literal['SUPER_ADMIN','SOC_MANAGER','SOC_ANALYST','VIEWER']
    blocked:bool=False

@app.patch('/api/users/{user_id}')
def update_user(user_id:int,body:UserUpdate,user=Depends(admin),db=Depends(db_session)):
    u=db.get(User,user_id)
    if not u: fail(404,'User not found')
    if u.id==user.id and (body.blocked or body.role!='SUPER_ADMIN'): fail(422,'Cannot remove your own administrator access')
    u.role=body.role; u.blocked=body.blocked; db.execute(delete(Session).where(Session.user_id==u.id)); audit(db,user.email,'update user',user_id); db.commit(); return serial(u)

@app.post('/api/users/{user_id}/revoke-sessions')
def revoke_sessions(user_id:int,user=Depends(admin),db=Depends(db_session)):
    db.execute(delete(Session).where(Session.user_id==user_id)); audit(db,user.email,'revoke sessions',user_id); db.commit(); return {'ok':True}

@app.get('/api/audit')
def audits(user=Depends(admin),db=Depends(db_session)): return [serial(a) for a in db.scalars(select(Audit).order_by(Audit.id.desc()).limit(500))]

@app.get('/api/settings')
def settings(user=Depends(current),db=Depends(db_session)):
    s=db.get(Setting,'retention_days'); return {'retention_days':s.value if s else 30,'heartbeat_timeout_seconds':180,'environment':'production' if production else 'development'}

class Retention(BaseModel):
    retention_days:int=Field(ge=1,le=365)

@app.put('/api/settings')
def save_settings(body:Retention,user=Depends(admin),db=Depends(db_session)):
    db.merge(Setting(key='retention_days',value=body.retention_days)); audit(db,user.email,'set retention',body.retention_days); db.commit(); return body

@app.get('/api/health')
def health(user=Depends(admin),db=Depends(db_session)):
    db.execute(select(1)); return {'database':'reachable','maintenance':'scheduled every 30 seconds','transport':'TLS required in production','version':'1.0.0','remote_execution':'not supported'}

REPORT_TYPES=['Endpoint Security Summary','Threat Detection Report','File Integrity Report','Endpoint Investigation Report','Agent Health Report','Analyst Activity Report']

@app.get('/api/reports')
def report_types(user=Depends(current)): return REPORT_TYPES

@app.get('/api/reports/export')
def export_report(report_type:str='Endpoint Security Summary',format:Literal['pdf','csv']='pdf',endpoint_id:int|None=None,user=Depends(analyst),db=Depends(db_session)):
    if report_type not in REPORT_TYPES: fail(422,'Unknown report type')
    rows=[]
    if report_type=='Analyst Activity Report':
        if user.role not in ('SUPER_ADMIN','SOC_MANAGER'): fail(403,'Manager access required')
        rows=[{'id':a.id,'time':a.time.isoformat(),'subject':a.actor,'detail':f'{a.action}: {a.detail}'} for a in db.scalars(select(Audit).order_by(Audit.id.desc()).limit(1000))]
    elif report_type=='Agent Health Report':
        rows=[{'id':e.id,'time':str(e.last_seen or 'Never'),'subject':e.hostname,'detail':f'OS: {e.os}; revoked: {e.revoked}; observed health: {json.dumps(e.health)}'} for e in db.scalars(select(Endpoint).where(*([Endpoint.id==endpoint_id] if endpoint_id else [])).limit(1000))]
    elif report_type=='File Integrity Report':
        rows=[{'id':e.id,'time':e.time.isoformat(),'subject':f'Endpoint {e.endpoint_id}','detail':json.dumps(e.data)} for e in db.scalars(select(Event).where(Event.kind=='file',*([Event.endpoint_id==endpoint_id] if endpoint_id else [])).order_by(Event.id.desc()).limit(1000))]
    else:
        rows=[{'id':a.id,'time':a.time.isoformat(),'subject':a.title,'detail':f'{a.severity}; {a.status}; endpoint {a.endpoint_id}; evidence event IDs {a.evidence}; {a.confidence}'} for a in db.scalars(select(Alert).where(*([Alert.endpoint_id==endpoint_id] if endpoint_id else [])).order_by(Alert.id.desc()).limit(1000))]
        if report_type=='Endpoint Investigation Report':
            alert_ids=[r['id'] for r in rows]
            rows += [{'id':n.id,'time':n.time.isoformat(),'subject':f'Analyst note on alert {n.alert_id}','detail':n.text} for n in db.scalars(select(Note).where(Note.alert_id.in_(alert_ids)).limit(1000))]
    db.add(Report(user_id=user.id,kind=report_type,format=format,scope=f'endpoint:{endpoint_id}' if endpoint_id else 'all endpoints',record_count=len(rows)))
    audit(db,user.email,'export report',f'{report_type}; {format}; {len(rows)} rows'); db.commit()
    if format=='csv':
        s=io.StringIO(); writer=csv.DictWriter(s,fieldnames=['id','time','subject','detail']); writer.writeheader()
        for row in rows:
            writer.writerow({k: "'"+str(v) if str(v).startswith(('=','+','-','@','\t','\r')) else v for k,v in row.items()})
        payload=s.getvalue().encode('utf-8-sig'); media='text/csv'
    else:
        from reportlab.lib import colors
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, PageBreak
        buffer=io.BytesIO(); styles=getSampleStyleSheet(); story=[]
        story += [Spacer(1,90),Paragraph('BAKARCIPHER<br/>ENDPOINTGUARD',styles['Title']),Spacer(1,30),Paragraph(escape(report_type),styles['Title']),Spacer(1,25),Paragraph('Monitor. Detect. Investigate. Protect.',styles['Heading2']),Paragraph(f'Assessment generated {now().isoformat()} UTC',styles['Normal']),Paragraph(f'Scope: {"endpoint "+str(endpoint_id) if endpoint_id else "all enrolled endpoints"}',styles['Normal']),PageBreak()]
        endpoint_count=db.scalar(select(func.count()).select_from(Endpoint).where(*([Endpoint.id==endpoint_id] if endpoint_id else [])))
        event_count=db.scalar(select(func.count()).select_from(Event).where(*([Event.endpoint_id==endpoint_id] if endpoint_id else [])))
        alert_count=db.scalar(select(func.count()).select_from(Alert).where(*([Alert.endpoint_id==endpoint_id] if endpoint_id else [])))
        for title,text in [('Executive summary',f'{len(rows)} stored records in this report. Scope includes {endpoint_count} endpoints, {event_count} retained events and {alert_count} alerts. Up to 1,000 primary records, newest first. No synthetic monitoring results.'),('Limitations','Heuristic and IOC matches require analyst validation. Missing privileges, offline agents and retention may limit evidence. This system does not contain endpoints.')]:
            story.extend([Paragraph(title,styles['Heading1']),Paragraph(text,styles['Normal']),Spacer(1,12)])
        story.append(Paragraph('Findings and evidence',styles['Heading1']))
        if not rows: story.append(Paragraph('No records found for the selected scope.',styles['Normal']))
        for row in rows:
            story.extend([Paragraph(escape(f"#{row['id']} · {row['subject']}"),styles['Heading3']),Paragraph(escape(row['time']),styles['Normal']),Paragraph(escape(row['detail']),styles['Normal']),Spacer(1,10)])
        for title,text in [('Recommendations','Review evidence-backed alerts, verify approved changes, investigate offline agents and tune rules to the authorized environment.'),('Conclusion','This report reflects stored observations at export time. Validate findings against endpoint context before taking action.')]: story.extend([Paragraph(title,styles['Heading1']),Paragraph(text,styles['Normal'])])
        def footer(canvas,doc):
            canvas.setFillColor(colors.HexColor('#142238')); canvas.setFont('Helvetica',9); canvas.drawString(40,25,'BakarCipher EndpointGuard | Confidential'); canvas.drawRightString(555,25,f'Page {doc.page}')
        SimpleDocTemplate(buffer,topMargin=45,bottomMargin=45).build(story,onFirstPage=footer,onLaterPages=footer)
        payload=buffer.getvalue(); media='application/pdf'
    return Response(payload,media_type=media,headers={'Content-Disposition':f'attachment; filename="endpointguard-report.{format}"'})

@app.get('/api/stream')
async def stream(request:Request,user=Depends(current)):
    session_id=request.state.session.id
    async def delivery():
        previous=None
        for _ in range(120):
            if await request.is_disconnected(): break
            with SessionLocal() as db:
                s=db.get(Session,session_id); u=db.get(User,user.id)
                if not s or s.expires<now() or not u or u.blocked: break
                cursor=[db.scalar(select(func.max(Event.id))) or 0,db.scalar(select(func.max(Audit.id))) or 0,db.scalar(select(func.count(Alert.id))),str(db.scalar(select(func.max(Endpoint.last_seen))))]
            if cursor!=previous:
                yield f'event: update\ndata: {json.dumps(cursor)}\n\n'; previous=cursor
            else: yield ': heartbeat\n\n'
            await asyncio.sleep(3)
    return StreamingResponse(delivery(),media_type='text/event-stream',headers={'X-Accel-Buffering':'no'})

# A production build can be served from the same origin as the API.
from pathlib import Path
if Path('dist/assets').is_dir():
    from fastapi.staticfiles import StaticFiles
    from fastapi.responses import FileResponse
    app.mount('/assets',StaticFiles(directory='dist/assets'),name='assets')
    @app.get('/{path:path}',include_in_schema=False)
    def frontend(path:str):
        if path=='api' or path.startswith('api/'): fail(404,'API route not found')
        return FileResponse('dist/index.html')
