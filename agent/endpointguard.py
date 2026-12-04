"""Visible, opt-in telemetry agent. No remote command or persistence capability."""
import argparse
import fnmatch
import hashlib
import json
import logging
import os
import platform
import signal
import socket
import ssl
import sqlite3
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone, timedelta
from pathlib import Path
from urllib.parse import urlparse

import httpx
import psutil
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

VERSION = '1.0.0'
log = logging.getLogger('endpointguard')

class Buffer:
    def __init__(self,path,max_events=10000):
        self.db=sqlite3.connect(path,check_same_thread=False)
        self.db.execute('CREATE TABLE IF NOT EXISTS queue (id INTEGER PRIMARY KEY, payload TEXT NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS baseline (path TEXT PRIMARY KEY, hash TEXT)')
        self.lock=threading.RLock(); self.max_events=max_events; self.dropped=0

    def add(self,kind,data):
        event={'event_id':uuid.uuid4().hex,'kind':kind,'data':data,'observed_at':datetime.now(timezone.utc).isoformat()}
        with self.lock:
            self.db.execute('INSERT INTO queue(payload) VALUES (?)',(json.dumps(event),))
            count=self.db.execute('SELECT COUNT(*) FROM queue').fetchone()[0]
            overflow=max(0,count-self.max_events)
            if overflow:
                self.db.execute('DELETE FROM queue WHERE id IN (SELECT id FROM queue ORDER BY id LIMIT ?)',(overflow,)); self.dropped+=overflow
            self.db.commit()

    def batch(self):
        with self.lock:
            cutoff=(datetime.now(timezone.utc)-timedelta(days=29)).isoformat()
            removed=self.db.execute("DELETE FROM queue WHERE json_extract(payload,'$.observed_at') < ?",(cutoff,)).rowcount
            self.dropped+=removed; self.db.commit()
            return self.db.execute('SELECT id,payload FROM queue ORDER BY id LIMIT 200').fetchall()

    def acknowledge(self,ids):
        with self.lock:
            self.db.executemany('DELETE FROM queue WHERE id=?',[(i,) for i in ids]); self.db.commit()

class Integrity(FileSystemEventHandler):
    def __init__(self,buffer,roots,exclusions,max_bytes,max_files=5000):
        self.buffer=buffer; self.roots=[Path(p).resolve() for p in roots]
        self.exclusions=exclusions; self.max_bytes=max_bytes; self.max_files=max_files

    def approved(self,path):
        p=Path(path)
        try:
            if p.is_symlink(): return False
            resolved=p.resolve()
            return any(resolved.is_relative_to(root) for root in self.roots) and not any(fnmatch.fnmatch(str(resolved),e) for e in self.exclusions)
        except OSError: return False

    def observe(self,path,baseline=False):
        if not self.approved(path): return
        p=Path(path); value=None
        if p.is_dir(): return
        try:
            if p.exists():
                if p.stat().st_size>self.max_bytes: return
                h=hashlib.sha256()
                with p.open('rb') as f:
                    remaining=self.max_bytes+1
                    while remaining>0:
                        block=f.read(min(65536,remaining))
                        if not block: break
                        remaining-=len(block); h.update(block)
                    if remaining<=0: return
                value=h.hexdigest()
        except (OSError,PermissionError): return
        key=str(p.resolve())
        with self.buffer.lock:
            old=self.buffer.db.execute('SELECT hash FROM baseline WHERE path=?',(key,)).fetchone()
            if old and old[0]==value: return
            if not old:
                count=self.buffer.db.execute('SELECT COUNT(*) FROM baseline').fetchone()[0]
                if count>=self.max_files: return
            if value: self.buffer.db.execute('INSERT OR REPLACE INTO baseline VALUES (?,?)',(key,value))
            else: self.buffer.db.execute('DELETE FROM baseline WHERE path=?',(key,))
            self.buffer.db.commit()
            if (not baseline or old) and (old or value):
                normalized=key.lower().replace('\\','/')
                persistence=any(part in normalized for part in ['/etc/cron','/etc/systemd/','/startup/','/start menu/programs/startup/'])
                self.buffer.add('file',{'path':key,'action':'deleted' if value is None else 'modified' if old else 'created','sha256':value,'previous_sha256':old[0] if old else None,'protected':True,'persistence':persistence})

    def scan(self):
        seen=set(); count=0
        for root in self.roots:
            for parent,dirs,files in os.walk(root,followlinks=False):
                dirs[:]=[d for d in dirs if self.approved(Path(parent)/d)]
                for name in files:
                    path=Path(parent)/name
                    if not self.approved(path): continue
                    if count>=self.max_files: break
                    count+=1; seen.add(str(path.resolve())); self.observe(path,baseline=True)
                if count>=self.max_files: break
        with self.buffer.lock: previous=self.buffer.db.execute('SELECT path FROM baseline').fetchall()
        for (path,) in previous:
            if not Path(path).exists(): self.observe(path)

    def on_any_event(self,event):
        if event.is_directory or event.event_type not in ('created','modified','deleted','moved'): return
        self.observe(event.src_path)
        if event.event_type=='moved': self.observe(event.dest_path)

def collect_processes(buffer,previous,max_processes,unexpected_privileged_names=()):
    current={}
    for p in psutil.process_iter(['pid','ppid','name','exe','create_time','cpu_percent','memory_percent']):
        if len(current)>=max_processes: break
        try:
            data=p.info; key=(data['pid'],data.get('create_time'))
            current[key]=data.get('name')
            try: parent_name=psutil.Process(data.get('ppid') or 0).name()
            except (psutil.NoSuchProcess,psutil.AccessDenied): parent_name=None
            suspicious=bool(parent_name and parent_name.lower() in {'winword.exe','excel.exe','powerpnt.exe','outlook.exe'} and str(data.get('name','')).lower() in {'powershell.exe','pwsh.exe','cmd.exe','wscript.exe','cscript.exe','mshta.exe'})
            privileged=False
            if hasattr(p,'uids') and str(data.get('name','')).lower() in unexpected_privileged_names:
                try: privileged=p.uids().effective==0
                except (psutil.NoSuchProcess,psutil.AccessDenied): pass
            buffer.add('process',{'pid':data['pid'],'ppid':data.get('ppid'),'name':data.get('name'),'exe':data.get('exe'),'start_time':data.get('create_time'),'cpu':data.get('cpu_percent'),'memory':data.get('memory_percent'),'parent_name':parent_name,'suspicious_parent_child':suspicious,'privileged_unexpected':privileged})
        except (psutil.NoSuchProcess,psutil.AccessDenied): continue
    # Only emit stops when a PID is no longer present, not when collection was truncated.
    for (pid,start),name in previous.items():
        if (pid,start) not in current and not psutil.pid_exists(pid): buffer.add('process_stop',{'pid':pid,'name':name})
    return current

def collect_network(buffer,max_connections,unexpected_ports=()):
    try:
        for c in psutil.net_connections(kind='inet')[:max_connections]:
            if c.raddr:
                buffer.add('network',{'pid':c.pid,'local_ip':c.laddr.ip,'local_port':c.laddr.port,'remote_ip':c.raddr.ip,'remote_port':c.raddr.port,'status':c.status,'unexpected':c.raddr.port in unexpected_ports})
    except (psutil.AccessDenied,OSError): log.warning('Network metadata unavailable: insufficient privileges')

class LogReader:
    """Read only selected log metadata. Never upload raw messages or usernames."""
    def __init__(self,buffer,enabled): self.buffer=buffer; self.enabled=enabled; self.since=time.time()
    def collect(self):
        if not self.enabled: return
        previous=self.since; self.since=time.time()
        try:
            if platform.system()=='Windows':
                # Fixed arguments, no shell, no remote execution. Event messages are excluded.
                ms=min(300000,max(1000,int((self.since-previous)*1000)))
                query=f'*[System[(EventID=4625 or EventID=1102) and TimeCreated[timediff(@SystemTime) <= {ms}]]]'
                result=subprocess.run(['wevtutil','qe','Security',f'/q:{query}','/f:xml','/c:100','/rd:true'],capture_output=True,text=True,timeout=8)
                if result.returncode: log.warning('Windows Security log access unavailable'); return
                import xml.etree.ElementTree as ET
                root=ET.fromstring('<Events>'+result.stdout+'</Events>')
                for e in root:
                    node=e.find('.//{*}EventID')
                    if node is None: continue
                    code=node.text
                    self.buffer.add('authentication' if code=='4625' else 'system',{'event_code':code,'source':'Windows Security',**({'outcome':'failure'} if code=='4625' else {'action':'logging_disabled'})})
            else:
                result=subprocess.run(['journalctl','--since',f'@{previous}','--until',f'@{self.since}','-n','100','-o','json','--no-pager'],capture_output=True,text=True,timeout=8)
                if result.returncode: log.warning('journald unavailable or inaccessible'); return
                for line in result.stdout.splitlines():
                    item=json.loads(line); message=item.get('MESSAGE','').lower()
                    if 'failed password' in message or 'authentication failure' in message:
                        self.buffer.add('authentication',{'outcome':'failure','source':'journald','event_code':'authentication_failure'})
                    elif 'audit' in message and 'disabled' in message:
                        self.buffer.add('system',{'action':'logging_disabled','source':'journald','event_code':'audit_disabled'})
        except (OSError,ValueError,subprocess.TimeoutExpired): log.warning('Selected OS logs unavailable')

def save_identity(path,identity):
    temp=path.with_suffix('.tmp'); temp.write_text(json.dumps(identity),encoding='utf-8')
    if os.name!='nt': temp.chmod(0o600)
    temp.replace(path)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',default='agent/config.json'); parser.add_argument('--enroll',action='store_true'); parser.add_argument('--once',action='store_true'); parser.add_argument('--rotate-token',action='store_true')
    args=parser.parse_args(); config=json.loads(Path(args.config).read_text())
    url=config['server'].rstrip('/'); parsed=urlparse(url)
    if parsed.scheme!='https' and not (config.get('allow_local_http') and parsed.scheme=='http' and parsed.hostname in ('localhost','127.0.0.1','::1')):
        raise SystemExit('TLS required; local HTTP requires explicit allow_local_http')
    logging.basicConfig(level=logging.INFO,format='%(asctime)s EndpointGuard %(levelname)s %(message)s')
    state=Path(config.get('state_dir','agent-state')); state.mkdir(mode=0o700,parents=True,exist_ok=True)
    identity_path=state/'identity.json'; stop=threading.Event()
    signal.signal(signal.SIGINT,lambda *_:stop.set()); signal.signal(signal.SIGTERM,lambda *_:stop.set())
    # Explicit context keeps certificate validation mandatory and never opts into
    # TLS key logging through inherited shell environment variables.
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.load_default_certs()
    if isinstance(config.get('ca_bundle'),str): tls.load_verify_locations(cafile=config['ca_bundle'])
    with httpx.Client(timeout=20,verify=tls,follow_redirects=False,trust_env=False) as client:
        if args.enroll:
            if identity_path.exists(): raise SystemExit('Already enrolled. Revoke old endpoint before removing its identity.')
            token=os.getenv('ENDPOINTGUARD_ENROLLMENT_TOKEN')
            if not token: raise SystemExit('Set ENDPOINTGUARD_ENROLLMENT_TOKEN to the short-lived enrollment token')
            response=client.post(url+'/api/agent/enroll',json={'token':token,'hostname':socket.gethostname(),'os':platform.platform(),'version':VERSION}); response.raise_for_status(); save_identity(identity_path,response.json())
            log.info('Enrollment complete; clear ENDPOINTGUARD_ENROLLMENT_TOKEN from your environment')
        if not identity_path.exists(): raise SystemExit('Enroll first with --enroll')
        identity=json.loads(identity_path.read_text()); client.headers['Authorization']='Bearer '+identity['agent_token']
        if args.rotate_token:
            response=client.post(url+'/api/agent/rotate-token'); response.raise_for_status(); identity['agent_token']=response.json()['agent_token']; save_identity(identity_path,identity); log.info('Token rotated'); return
        buffer=Buffer(state/'buffer.db',max(250,min(config.get('max_buffer_events',10000),50000)))
        roots=config.get('watch_directories',[])
        for root in roots:
            p=Path(root).resolve()
            if not p.is_dir() or p==Path(p.anchor) or p==Path.home(): raise SystemExit('Watch directories must be existing, explicitly scoped directories; disk and home roots are rejected')
        integrity=Integrity(buffer,roots,config.get('exclusions',[]),min(config.get('max_hash_bytes',10485760),104857600),min(config.get('max_watch_files',5000),50000)); integrity.scan()
        observer=Observer()
        for root in roots: observer.schedule(integrity,root,recursive=True)
        if roots: observer.start()
        logs=LogReader(buffer,config.get('collect_os_logs',False)); previous={}; backoff=1
        log.info('Visible monitoring active for %s; Ctrl+C to stop. Watched directories: %s',socket.gethostname(),roots)
        try:
            while not stop.is_set():
                buffer.add('heartbeat',{'cpu':psutil.cpu_percent(),'memory':psutil.virtual_memory().percent,'version':VERSION,'dropped_events':buffer.dropped})
                previous=collect_processes(buffer,previous,max(10,min(config.get('max_processes',250),1000)),[str(n).lower() for n in config.get('unexpected_privileged_names',[])])
                collect_network(buffer,max(1,min(config.get('max_connections',100),500)),config.get('unexpected_outbound_ports',[])); logs.collect()
                try:
                    for _ in range(10):
                        batch=buffer.batch()
                        if not batch: break
                        response=client.post(url+'/api/agent/telemetry',json={'events':[json.loads(row[1]) for row in batch]})
                        if response.status_code==401: raise SystemExit('Agent revoked or credentials invalid; stopping')
                        response.raise_for_status(); buffer.acknowledge([row[0] for row in batch])
                    backoff=1
                except httpx.HTTPError as exc:
                    log.warning('Delivery failed (%s); telemetry remains in bounded local buffer',type(exc).__name__)
                    if args.once: return
                    stop.wait(backoff); backoff=min(300,backoff*2)
                if args.once: break
                stop.wait(max(5,min(config.get('interval_seconds',30),300)))
        finally:
            if roots: observer.stop(); observer.join(timeout=5)
            buffer.db.close(); log.info('Agent stopped')

if __name__=='__main__': main()
