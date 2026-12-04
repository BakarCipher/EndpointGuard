from datetime import timedelta
from sqlalchemy import select
from .database import Rule, Event, Alert, Indicator, now

BUILTINS = [
 ('Repeated failed authentication', 'high', {'kind':'authentication', 'field':'outcome','op':'eq','value':'failure'}, 5, 'T1110'),
 ('Execution from temporary directory', 'medium', {'kind':'process','field':'exe','op':'contains_any','value':['/tmp/', '\\temp\\', '/var/tmp/']}, 1, 'T1204'),
 ('Unexpected office-to-shell process', 'high', {'kind':'process','field':'suspicious_parent_child','op':'eq','value':True}, 1, 'T1059'),
 ('Unexpected privileged activity', 'high', {'kind':'process','field':'privileged_unexpected','op':'eq','value':True}, 1, ''),
 ('Security logging disabled', 'high', {'kind':'system','field':'action','op':'eq','value':'logging_disabled'}, 1, 'T1562.002'),
 ('Persistence configuration changed', 'medium', {'kind':'file','field':'persistence','op':'eq','value':True}, 1, ''),
 ('Protected file changed', 'medium', {'kind':'file','field':'protected','op':'eq','value':True}, 1, ''),
 ('Unexpected outbound connection', 'medium', {'kind':'network','field':'unexpected','op':'eq','value':True}, 1, ''),
 ('Agent heartbeat lost', 'high', {'kind':'agent_health','field':'action','op':'eq','value':'heartbeat_lost'}, 1, ''),
]

def matches(rule, event):
    c = rule.conditions
    if event.kind != c['kind']: return False
    value = event.data.get(c['field'])
    if c['op'] == 'eq': return value == c['value']
    if c['op'] == 'contains_any':
        return isinstance(value, str) and any(str(v).lower() in value.lower() for v in c['value'])
    return False

def detect(db, event):
    for rule in db.scalars(select(Rule).where(Rule.enabled == True)):
        if not matches(rule, event): continue
        candidates = list(db.scalars(select(Event).where(Event.endpoint_id == event.endpoint_id, Event.kind == event.kind, Event.time >= now()-timedelta(seconds=rule.window))))
        evidence = [e.id for e in candidates if matches(rule, e)]
        if len(evidence) < rule.threshold: continue
        previous = db.scalar(select(Alert).where(Alert.endpoint_id == event.endpoint_id, Alert.rule_id == rule.id, Alert.time >= now()-timedelta(seconds=rule.suppression)))
        if not previous:
            db.add(Alert(endpoint_id=event.endpoint_id, rule_id=rule.id, title=rule.name, severity=rule.severity, evidence=evidence[-100:]))
    for ioc in db.scalars(select(Indicator).where(Indicator.expires > now())):
        fields = {'ip':['remote_ip'], 'domain':['domain'], 'sha256':['sha256']}[ioc.kind]
        if any(str(event.data.get(f, '')).lower() == ioc.value.lower() for f in fields):
            previous = db.scalar(select(Alert).where(Alert.endpoint_id == event.endpoint_id, Alert.title == f'IOC match: {ioc.value}', Alert.time >= now()-timedelta(hours=1)))
            if not previous:
                db.add(Alert(endpoint_id=event.endpoint_id, title=f'IOC match: {ioc.value}', severity='high', confidence=f'Indicator confidence {ioc.confidence}%; source: {ioc.source}', evidence=[event.id]))
