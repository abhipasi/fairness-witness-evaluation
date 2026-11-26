import copy
import hashlib
import json
import pytest
from .test_revision import evidence
from configuration import REGIONS, sha
from authenticated import canonical
from collect import collect
from prepare_campaign import prepare
from paired_analysis import analyze

def telemetry_row(t):
    return {'time_ns':t,'rss_bytes':1,'mem_total_bytes':100,'mem_available_bytes':90,'disk_free_bytes':80*2**30,
            'disk_total_bytes':100*2**30,'incoming_queue':0,'outgoing_queue_max':0,'queue_limit':4096,
            'future_bytes':0,'future_bytes_limit':64*2**20,'future_rounds':0}

@pytest.fixture
def collected_run(tmp_path, evidence):
    plan, _, _, history = evidence
    root=tmp_path/'run';root.mkdir()
    (root/'plan.json').write_text(json.dumps(plan));(root/'plan.sha256').write_text(sha(plan))
    sources={'synthetic-test':'not-real-host-evidence'}
    (root/'source_hashes.json').write_text(json.dumps(sources))
    rows=[]
    for r,record in enumerate(history):
        t=r*1000000000;body=bytes.fromhex(record['final']['proposal']['value']['body'])
        rows.append({'round':r,'count':2,'start_ns':t,'body_generated_ns':t+1,'vdf_done_ns':t+2,
                     'node_ready_ns':t+3,'final_persisted_ns':t+1000000000,'final_view':record['final']['fc']['view'],
                     'digest':record['final']['fc']['digest'],'body_sha256':hashlib.sha256(body).hexdigest()})
    head=hashlib.sha256(b'FW_PREVIOUS_OUTPUT_V3\x00'+bytes.fromhex(history[-1]['y'])).hexdigest()
    for i,region in enumerate(REGIONS):
        folder=root/'hosts'/region;folder.mkdir(parents=True)
        values={'provenance.json':{'source_sha256':sources,'plan_pin':sha(plan),'local_ids':[i],'index':i,'n':7,'f':2,'q':5},
                'end.json':{'failed':False},'status.json':{'state':'complete'},'timings.json':rows,
                'summary.json':{'complete':True,'head':head,'rounds':3,'measured_rounds':3,
                                'elapsed_seconds':3.,'unique_payloads':6,'finalized_payloads_per_second':2.}}
        for name,value in values.items():(folder/name).write_text(json.dumps(value))
        (folder/'events.jsonl').write_text(json.dumps({'time_ns':5,'kind':'start_observed'})+'\n')
        (folder/'telemetry.jsonl').write_text(''.join(json.dumps(telemetry_row(t*10**9))+'\n' for t in range(4)))
        (folder/'chain.jsonl').write_bytes(b'\n'.join(canonical(r) for r in [{'genesis':plan['genesis']}]+history)+b'\n')
    return root

def test_complete_records_validated(collected_run):
    result=collect(collected_run)
    assert result['validated'] and len(result['hosts'])==7
    assert result['minimum_host_payloads_per_second']==2.
    hashes=json.loads((collected_run/'FILES_SHA256.json').read_text())
    assert all(hashlib.sha256((collected_run/n).read_bytes()).hexdigest()==h for n,h in hashes.items())

@pytest.mark.parametrize('attack',['missing_host','failed','timing','signature','source','rate','head',
                                   'no_events','no_telemetry','bad_event'])
def test_incomplete_or_tampered_collection_never_accepted(collected_run, attack):
    folder=collected_run/'hosts/mumbai'
    if attack=='missing_host':folder.rename(collected_run/'missing-host')
    elif attack=='no_events':(folder/'events.jsonl').unlink()
    elif attack=='no_telemetry':(folder/'telemetry.jsonl').unlink()
    elif attack=='bad_event':(folder/'events.jsonl').write_text('{"kind":"x"}\n')
    else:
        file={'failed':'end.json','timing':'timings.json','signature':'chain.jsonl','source':'provenance.json',
              'rate':'summary.json','head':'summary.json'}[attack]
        p=folder/file
        if attack=='signature':
            rows=[json.loads(l) for l in p.read_text().splitlines()]
            rows[-1]['final']['fc']['votes'][0]['signature']='00'*64
            p.write_bytes(b'\n'.join(canonical(r) for r in rows)+b'\n')
        else:
            obj=json.loads(p.read_text())
            if attack=='failed':obj['failed']=True
            elif attack=='timing':obj[1]['final_persisted_ns']=0
            elif attack=='source':obj['source_sha256']={}
            elif attack=='rate':obj['finalized_payloads_per_second']=999
            else:obj['head']='00'*32
            p.write_text(json.dumps(obj))
    with pytest.raises(Exception):collect(collected_run)
    assert json.loads((collected_run/'VALIDATION_STATUS.json').read_text())['state']=='failed'

def test_prepared_pair_matches_except_T_and_missing_arms_rejected(tmp_path):
    hosts=[{'region':r,'host':'127.0.0.1','port':30000+i} for i,r in enumerate(REGIONS)]
    root=tmp_path/'campaign';m=prepare(root,hosts,bytes(32),blocks=2,batch=2,measured=3,warmup=0)
    assert [r['arm'] for r in m['runs']]==['paced','low','low','paced']
    lo=json.loads((root/'b00_low/plan.json').read_text());hi=json.loads((root/'b00_paced/plan.json').read_text())
    lo['genesis']['T']=95000;assert lo==hi
    with pytest.raises(Exception):analyze(root)  # Plans alone are not results.


def test_events_are_split_by_measurement_interval(collected_run):
    folder=collected_run/'hosts/tokyo'
    rows=[{'time_ns':-1,'kind':'send_retry'},{'time_ns':2*10**9,'kind':'send_retry'},
          {'time_ns':10**12,'kind':'peer_connection_closed'}]
    (folder/'events.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows))
    e=collect(collected_run)['hosts']['tokyo']['events']
    assert e=={'before_measurement':{'send_retry':1},'during_measurement':{'send_retry':1},
               'after_measurement':{'peer_connection_closed':1}}
