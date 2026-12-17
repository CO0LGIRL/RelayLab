"""Run against the local compose stack, saving each raw observation."""
import json
import pathlib
import subprocess
import sys

out = pathlib.Path('reports')
out.mkdir(exist_ok=True)


def profile(name, label):
    cmd = ['sh', 'lab.sh', 'run', '--profile', name, '--size', '256', '--rate', '10']
    r = subprocess.run(cmd, stdout=subprocess.PIPE, timeout=115)
    (out / (label+'.json')).write_bytes(r.stdout)
    data = json.loads(r.stdout)
    m = data['metrics']
    assert m['min_gap_ms'] >= 99.9 and m['active_peak'] == 2
    assert m['cleanup_unconfirmed'] == m['client_outstanding'] == 0
    assert m['allocated_total'] == m['deleted_confirmed'] == 2*m['cycles_started']
    assert m['invalid'] == 0 and m['sent_datagrams'] <= 1000
    assert m['echo_sent'] == m['echo_verified']
    ports = set()
    for c in data['cycles']:
        a,b = c['clients']
        ports.update([a['source_port'],b['source_port']])
        assert a['relay'] != b['relay'] and a['delete']==b['delete']==0
        assert all(e['returned_by_b'] for e in c['echo'])
        assert all(any(e['method']==8 and e['code']==0 for e in x['events']) for x in [a,b])
    assert len(ports)==2*len(data['cycles'])
    if name=='stop':
        assert r.returncode==130 and data['stop']=='cancelled'
        assert m['cycles_cancelled']==1 and m['echo_sent']==2 and m['cycles_started']==1
    else:
        assert data['ok'] and r.returncode==0
        assert m['refreshed']==m['allocated_total']
        assert m['echo_verified']=={'smoke':6,'warm':1,'stable':50,'churn':50,'ten':10}[name]


profile('warm','warm-smoke')
profile('smoke','smoke')
if '--full' in sys.argv:
    for name in ('stable','churn','stop'):
        profile('warm','warm-'+name)
        for i in range(1,2 if name=='stop' else 4):
            profile(name, name+str(i))
