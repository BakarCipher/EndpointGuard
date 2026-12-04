import hashlib
from pathlib import Path
from agent.endpointguard import Buffer, Integrity, collect_processes
import json

def test_fim_hash_lifecycle_and_exclusions(tmp_path):
    root=tmp_path/'approved'; root.mkdir()
    file=root/'config.txt';file.write_text('baseline')
    buffer=Buffer(tmp_path/'queue.db')
    fim=Integrity(buffer,[root],['*.tmp'],1024)
    fim.scan();assert not buffer.batch()
    file.write_text('changed');fim.observe(file)
    payload=json.loads(buffer.batch()[-1][1]);assert payload['data']['action']=='modified'
    assert payload['data']['sha256']==hashlib.sha256(b'changed').hexdigest()
    file.unlink();fim.observe(file)
    assert json.loads(buffer.batch()[-1][1])['data']['action']=='deleted'
    hidden=root/'exclude.tmp';hidden.write_text('excluded');fim.observe(hidden)
    assert len(buffer.batch())==2
    outside=tmp_path/'outside';outside.write_text('private');fim.observe(outside)
    assert len(buffer.batch())==2
    buffer.db.close()

def test_bounded_buffer_and_retry_identity(tmp_path):
    buffer=Buffer(tmp_path/'q.db',max_events=3)
    for i in range(5):buffer.add('heartbeat',{'cpu':i})
    rows=buffer.batch();assert len(rows)==3 and buffer.dropped==2
    assert rows==buffer.batch() # same IDs persist until delivery acknowledgement
    buffer.acknowledge([r[0] for r in rows]);assert not buffer.batch();buffer.db.close()

def test_real_process_normalization(tmp_path):
    buffer=Buffer(tmp_path/'q.db')
    processes=collect_processes(buffer,{},5)
    assert processes
    for _,payload in buffer.batch():
        data=json.loads(payload);assert data['kind']=='process' and isinstance(data['data']['pid'],int)
        assert 'cmdline' not in data['data']
    buffer.db.close()
