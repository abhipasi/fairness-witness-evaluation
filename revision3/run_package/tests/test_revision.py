import copy
import json
import queue
from pathlib import Path
import pytest
from configuration import make_plan, make_chain, validate_plan, REGIONS
from authenticated import anchor_for, digest, pack, verify_bundle, canonical
from checkpoint import checkpoint_from_verified_history, verify_suffix, bootstrap
from benchmark import Network
from stage8v2_workload import make_batch
from router import Router
from profiling import Profile

@pytest.fixture(scope='module')
def evidence():
    plan = make_plan('TEST_REVISION2', bytes(32), batch=2, warmup=0, measured=3)
    c, keys = make_chain(plan); anchor = anchor_for(c.genesis, c.snapshot); history = []
    for _ in range(3):
        y, pi = c.evaluate(); body = b''.join(make_batch(c.round, 2))
        class Round:
            groups = {r: [i] for i,r in enumerate(REGIONS)}
            def node(self, ids): return c.node(y, pi, body, {i: keys[i] for i in ids})
        network = Network(Round()); network.start(); network.drain(); network.assert_agreement(True)
        record = {'round': c.round, 'previous': c.previous.hex(), 'y': y.hex(), 'pi': pi.hex(), 'final': network.nodes[0].final}
        c._accept(record, False); history.append(record)
    return plan, c.vdf, anchor, history

def test_actual_seven_validator_configuration(evidence):
    plan, _, _, _ = evidence
    c, keys = make_chain(plan)
    assert c.snapshot.n == len(keys) == 7 and c.genesis['f'] == 2
    assert c.snapshot.total_stake == 7 and plan['q'] == 5
    for changes in [{'n':48}, {'f':15}, {'q':32}, {'stakes':[1]*48}]:
        with pytest.raises((ValueError, KeyError)): validate_plan({**plan, **changes})

def test_small_T_rejected():
    from production_vdf import VDFError
    with pytest.raises(VDFError): make_plan('TEST', bytes(32), T=100)

@pytest.mark.parametrize('height', [1,2])
def test_checkpoint_agrees_with_full_replay(evidence, height):
    _, vdf, anchor, history = evidence; ap = digest(anchor)
    checkpoint, pin = checkpoint_from_verified_history(anchor, ap, vdf, history[:height])
    assert verify_suffix(anchor, ap, checkpoint, pin, canonical(history[height:]), vdf, 2, height) == verify_bundle(pack(anchor, history), ap, vdf, 2)

@pytest.mark.parametrize('attack', ['pin','anchor','height','next','descriptor','signature','proof','body','skip','reorder','rollback','expected_round'])
def test_checkpoint_rejects_substitutions(evidence, attack):
    _, vdf, anchor, original = evidence; history = copy.deepcopy(original); ap = digest(anchor)
    cp, pin = checkpoint_from_verified_history(anchor, ap, vdf, history[:1]); obj = json.loads(cp)
    suffix = history[1:]; floor = 1; expected = 2
    if attack == 'pin': pin = '00'*32
    elif attack == 'anchor': ap = '00'*32
    elif attack in ('height','next','descriptor'):
        if attack == 'height': obj['height'] = 2
        elif attack == 'next': obj['next_input'] = '00'*32
        else: obj['descriptor'] = '00'*32
        cp = canonical(obj)  # Original trusted pin must reject modified head.
    elif attack == 'signature': suffix[-1]['final']['fc']['votes'][0]['signature'] = '00'*64
    elif attack == 'proof': suffix[-1]['pi'] = '00'*256
    elif attack == 'body': suffix[-1]['final']['proposal']['value']['body'] = '00'*512
    elif attack == 'skip': suffix = suffix[1:]
    elif attack == 'reorder': suffix = list(reversed(suffix))
    elif attack == 'rollback': floor = 2
    else: expected = 1
    with pytest.raises(Exception): verify_suffix(anchor, ap, cp, pin, canonical(suffix), vdf, expected, floor)

def test_checkpoint_pin_does_not_authenticate_different_anchor(evidence):
    _, vdf, anchor, h = evidence
    cp, pin = checkpoint_from_verified_history(anchor, digest(anchor), vdf, h[:1])
    a = json.loads(anchor); a['genesis']['chain'] = b'ANOTHER_CHAIN'.hex(); a = canonical(a)
    with pytest.raises(ValueError): bootstrap(a, digest(a), cp, pin, vdf, 1)

def test_profiler_agreement_and_no_double_count(evidence):
    _, vdf, a, h = evidence; raw = pack(a,h); original = verify_bundle(raw,digest(a),vdf,2)
    method = type(vdf).verify_protocol
    with Profile() as p: profiled = verify_bundle(raw,digest(a),vdf,2)
    assert original == profiled and type(vdf).verify_protocol is method
    assert p.count['signature_verification'] > 0 and p.count['vdf_verification'] == 3
    assert p.count['hex_serialization'] > 0
    assert abs(sum(p.ns.values())-p.total_ns) <= 1
    assert all(v >= 0 for v in p.ns.values())

def test_profiler_restores_after_exception(evidence):
    _, vdf, a, h = evidence; method = type(vdf).verify_protocol
    with pytest.raises(ValueError):
        with Profile(): verify_bundle(pack(a,h),'00'*32,vdf,2)
    assert type(vdf).verify_protocol is method

class FakeTransport:
    def __init__(self): self.incoming = queue.Queue(); self.sent = []
    def send(self, dest, message): self.sent.append((dest, message))

def message(r, **kw): return {'sender': 1, 'round': r, 'type': 'COMMIT', 'payload': {}, **kw}

def test_router_future_stale_and_fetch():
    t = FakeTransport(); r = Router(0,t)
    assert r.accept(message(1),0) is None and r.buffer_bytes > 0
    assert r.next(1) == message(1) and r.buffer_bytes == 0
    assert r.accept(message(0),1) is None
    r.remember_final(0, {'final':'example'})
    r.accept(message(0,type='FETCH'),1)
    assert t.sent[0][0] == 1 and t.sent[0][1]['type'] == 'FC'

@pytest.mark.parametrize('bad', [None, [], {}, message(0,sender=True), message(-1), message(0,type=[]),message(0,payload=[]),message(0,type='UNKNOWN')])
def test_bad_envelope_does_not_kill_router(bad):
    r = Router(0, FakeTransport()); assert r.accept(bad,0) is None
    assert r.rejected == 1 and r.accept(message(0),0) == message(0)

def test_future_capacity_is_explicit_failure():
    r = Router(0, FakeTransport())
    with pytest.raises(RuntimeError): r.accept(message(9),0)

def test_duplicate_final_does_not_change_chain(evidence):
    plan,_,_,h = evidence; c,_ = make_chain(plan); c._accept(h[0],False)
    with pytest.raises(ValueError): c._accept(h[0],False)
    assert c.round == 1

def test_invalid_message_returns_false_without_disabling_node(evidence, tmp_path):
    from linked import DurableNode
    plan,_,_,_ = evidence; c,keys = make_chain(plan); y,pi = c.evaluate()
    node = DurableNode(c.node(y,pi,b''.join(make_batch(0,2)),{0:keys[0]}),tmp_path/'node.jsonl')
    try:
        assert node.receive('COMMIT',{}) is False
        assert not node.failed and node.final is None
        node.propose()
    finally: node.close()
