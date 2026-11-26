import copy
import hashlib
import json
import sys
from pathlib import Path
import pytest
sys.path.insert(0,str(Path(__file__).parent/'code'))
from benchmark import Fixture, Network
from linked import Chain, DurableNode
from consensus_v3 import canonical
from stage8v2_workload import make_batch
from leader_selection import StakeSnapshot


@pytest.fixture(scope='module')
def fixture(): return Fixture()

def chain(f,path=None,**changes):
    args=dict(snapshot=f.snapshot,vdf=f.vdf,chain_id=b'LOCAL_TEST',
              seed=bytes(32),T=1000,f=1,path=path)
    args.update(changes)
    return Chain(**args)

class Round:
    def __init__(self,c,f,body=None):
        self.c,self.f=c,f
        self.y,self.pi=c.evaluate()
        self.body=body or b''.join(make_batch(c.round,2))
        self.groups=f.groups
    def node(self,ids):
        return self.c.node(self.y,self.pi,self.body,{i:self.f.sks[i] for i in ids})

def finish(r,drop=None):
    net=Network(r,drop=drop)
    net.start(); net.drain()
    if any(n.final is None for n in net.nodes): net.timeout_all(); net.drain()
    net.assert_agreement(complete=True)
    return net

def test_three_linked_rounds_and_reload(fixture,tmp_path):
    p=tmp_path/'chain.jsonl'
    c=chain(fixture,p)
    previous=[]
    for _ in range(3):
        r=Round(c,fixture); net=finish(r)
        old=c.previous
        c.accept(r.y,r.pi,net.nodes[0].final)
        assert c.previous==hashlib.sha256(b'FW_PREVIOUS_OUTPUT_V3\x00'+r.y).digest()
        assert c.previous!=old
        previous.append(c.previous.hex())
    c.close()
    restored=chain(fixture,p)
    assert restored.round==3 and restored.previous.hex()==previous[-1]
    restored.close()

@pytest.mark.parametrize('mutation',['replace','reorder','count'])
def test_payload_independence_and_certificate_binding(fixture,mutation):
    c=chain(fixture); r=Round(c,fixture)
    original=r.body
    body={'replace':bytes([99])*len(original),'reorder':original[256:]+original[:256],
          'count':original+bytes(256)}[mutation]
    a=r.node(list(range(len(fixture.sks))))
    b=c.node(r.y,r.pi,body,dict(enumerate(fixture.sks)))
    assert a.binding==b.binding and a.leader(0)==b.leader(0)
    av,bv=a.make_value(0),b.make_value(0)
    assert a.check_value(av).proposal_digest!=b.check_value(bv).proposal_digest
    assert a.check_value(bv)  # valid leader can propose a different body
    net=finish(r)
    forged=copy.deepcopy(net.nodes[0].final)
    forged['proposal']['value']=bv
    with pytest.raises(Exception): a.check_final(forged)

@pytest.mark.parametrize('field',['seed','chain_id','T','snapshot'])
def test_election_substitution_rejected(fixture,field):
    c=chain(fixture); r=Round(c,fixture)
    changes={'seed':b'x'*32,'chain_id':b'OTHER','T':1001,
             'snapshot':StakeSnapshot([{**fixture.snapshot.validator(i),'stake':i+1} for i in range(4)])}
    other=chain(fixture,**{field:changes[field]})
    with pytest.raises(Exception): other.node(r.y,r.pi,r.body,{})

def test_stale_final_and_skip_rejected(fixture):
    c=chain(fixture); r=Round(c,fixture); final=finish(r).nodes[0].final
    c.accept(r.y,r.pi,final)
    with pytest.raises(Exception): c.accept(r.y,r.pi,final)
    record={'round':c.round+1,'previous':c.previous.hex(),'y':r.y.hex(),'pi':r.pi.hex(),'final':final}
    with pytest.raises(Exception): c._accept(record,False)

def test_final_encoding_does_not_change_next_seed(fixture):
    a,b=chain(fixture),chain(fixture)
    r=Round(a,fixture); net=finish(r); final=net.nodes[0].final
    # Add another valid COMMIT signer to form a distinct valid quorum encoding.
    alternate=copy.deepcopy(final)
    cert=alternate['fc']; used={v['validator'] for v in cert['votes']}
    missing=next(i for i in range(len(fixture.sks)) if i not in used)
    node=r.node([missing])
    vote=node.sign({**node.base('COMMIT',cert['view']),'digest':cert['digest']},missing)
    cert['votes']=sorted(cert['votes']+[vote],key=lambda v:v['validator'])
    assert canonical(final)!=canonical(alternate)
    a.accept(r.y,r.pi,final); b.accept(r.y,r.pi,alternate)
    assert a.previous==b.previous

def test_withholding_recovers_same_election(fixture):
    c=chain(fixture); r=Round(c,fixture)
    net=finish(r,lambda s,d,m:m['type']=='PROPOSAL' and m['payload']['view']==0)
    assert all(n.final['fc']['view']==1 for n in net.nodes)
    c.accept(r.y,r.pi,net.nodes[0].final)
    assert c.previous==hashlib.sha256(b'FW_PREVIOUS_OUTPUT_V3\x00'+r.y).digest()

def test_restart_after_prepare_and_timeout(fixture,tmp_path):
    c=chain(fixture); r=Round(c,fixture)
    # Withhold commits so durable validators retain prepared locks before restart.
    net=Network(r,drop=lambda s,d,m:m['type']=='COMMIT')
    paths=[tmp_path/f'{i}.jsonl' for i in range(4)]
    net.nodes=[DurableNode(n,p) for n,p in zip(net.nodes,paths)]
    net.start(); net.drain()
    assert all(n.high is not None and n.final is None for n in net.nodes)
    digests=[n.high['pc']['digest'] for n in net.nodes]
    net.timeout_all()
    for n in net.nodes: n.close()
    net.nodes=[DurableNode(r.node(ids),p) for ids,p in zip(r.groups.values(),paths)]
    assert all(0 in n.expired for n in net.nodes)
    assert [n.high['pc']['digest'] for n in net.nodes]==digests
    net.drop=lambda s,d,m:False
    net.drain(); net.assert_agreement(complete=True)
    assert all(n.final['fc']['digest']==digests[0] for n in net.nodes)
    for n in net.nodes: n.close()

def test_journal_lock_context_and_truncation(fixture,tmp_path):
    r=Round(chain(fixture),fixture); p=tmp_path/'node.jsonl'
    a=DurableNode(r.node([0]),p)
    with pytest.raises(OSError): DurableNode(r.node([0]),p)
    a.propose(); a.close()
    with pytest.raises(Exception): DurableNode(r.node([1]),p)
    with p.open('ab') as f:f.write(b'{')
    with pytest.raises(Exception): DurableNode(r.node([0]),p)

def test_exact_whale_intervals(fixture):
    stakes=[35,25,20,20]
    snapshot=StakeSnapshot([{**fixture.snapshot.validator(i),'stake':stake} for i,stake in enumerate(stakes)])
    counts=[0]*4
    for u in range(snapshot.total_stake): counts[snapshot.find_interval(u)]+=1
    assert counts==stakes

@pytest.mark.parametrize('which',['output','proof'])
def test_changed_vdf_material(fixture,which):
    c=chain(fixture); r=Round(c,fixture)
    y,pi=r.y,r.pi
    if which=='output': y=y[:-1]+bytes([y[-1]^1])
    else: pi=pi[:-1]+bytes([pi[-1]^1])
    with pytest.raises(Exception): c.node(y,pi,r.body,{})

def test_below_quorum_does_not_advance(fixture):
    c=chain(fixture); r=Round(c,fixture)
    net=Network(r,silent=[0,1]); net.start(); net.drain(); net.timeout_all(); net.drain()
    assert all(n.final is None for n in net.nodes)
    assert c.round==0 and c.previous==bytes(32)

def test_body_bytes_cannot_change_without_resigning(fixture):
    r=Round(chain(fixture),fixture); n=r.node(range(4)); value=n.make_value(0)
    value['body']='00'*len(r.body)
    with pytest.raises(Exception): n.check_value(value)

def test_process_exit_releases_lock_and_preserves_timeout(fixture,tmp_path):
    import subprocess
    p=tmp_path/'exit.jsonl'
    script="""
import os,sys
sys.path.insert(0,sys.argv[1])
from test_linked import Fixture,chain,Round
from linked import DurableNode
r=Round(chain(Fixture()),Fixture())
n=DurableNode(r.node([0]),sys.argv[2])
n.timeout(0)
os._exit(0)
"""
    proc=subprocess.run([sys.executable,'-c',script,str(Path(__file__).parent.resolve()),str(p)],timeout=30)
    assert proc.returncode==0
    r=Round(chain(fixture),fixture)
    restored=DurableNode(r.node([0]),p)
    assert restored.expired=={0} and restored.timeout_sent=={0}
    assert len(restored.take_outbox())==1
    restored.timeout(0)
    assert restored.take_outbox()==[]
    restored.close()

