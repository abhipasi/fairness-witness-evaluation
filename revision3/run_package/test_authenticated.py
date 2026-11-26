import copy,hashlib,sys
from pathlib import Path
import pytest
from authenticated import anchor_for,digest,pack,unpack,verify_bundle,load_anchor,PersistentClient,canonical
from test_linked import Fixture,chain,Round,finish

@pytest.fixture(scope='module')
def evidence():
    f=Fixture();c=chain(f);anchor=anchor_for(c.genesis,c.snapshot);history=[]
    for r in range(2):
        fixture=Round(c,f);net=finish(fixture)
        record={'round':r,'previous':c.previous.hex(),'y':fixture.y.hex(),'pi':fixture.pi.hex(),'final':net.nodes[0].final}
        c._accept(record,False);history.append(record)
    return f,anchor,history

def test_round_zero_and_linked_bundle(evidence):
    f,a,h=evidence
    assert verify_bundle(pack(a,h[:1]),digest(a),f.vdf,0)['height']==1
    assert verify_bundle(pack(a,h),digest(a),f.vdf,1)['height']==2

@pytest.mark.parametrize('attack',['stake','seed','pin','skip','body','proof','signature','trailing','old_round'])
def test_substitution_rejected(evidence,attack):
    f,a,h=evidence;h=copy.deepcopy(h);pin=digest(a);expected=1
    if attack in ['stake','seed']:
        import json
        obj=json.loads(a)
        if attack=='stake':obj['validators'][0]['stake']+=1
        else:obj['genesis']['seed']='ab'*32
        a=canonical(obj)
    elif attack=='pin':pin='00'*32
    elif attack=='skip':h=h[1:]
    elif attack=='body':h[-1]['final']['proposal']['value']['body']='00'*512
    elif attack=='proof':h[-1]['pi']='00'*256
    elif attack=='signature':h[-1]['final']['fc']['votes'][0]['signature']='00'*64
    elif attack=='old_round':expected=0
    raw=pack(a,h)
    if attack=='trailing':raw+=b'X'
    with pytest.raises(Exception):verify_bundle(raw,pin,f.vdf,expected)

def test_persisted_checkpoint_restart_and_replay(evidence,tmp_path):
    f,a,h=evidence;p=tmp_path/'head.jsonl'
    client=PersistentClient(a,digest(a),f.vdf,p)
    assert client.accept(h[0])==1
    client.close()
    restored=PersistentClient(a,digest(a),f.vdf,p)
    assert restored.chain.round==1
    with pytest.raises(Exception):restored.accept(h[0])
    assert restored.accept(h[1])==2
    restored.close()

def test_duplicate_json_and_legacy_format_rejected(evidence):
    f,a,h=evidence
    with pytest.raises(Exception):unpack(b'FWAC\x01'+pack(a,h)[5:])
    bad=b'{"version":3,"version":3}'
    with pytest.raises(Exception):load_anchor(bad,digest(bad),f.vdf)
