"""Fixed seven-voter research deployment; keys are deterministic test keys."""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'code'))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from leader_selection import StakeSnapshot
from production_vdf import ResearchWesolowskiVDF
from linked import Chain
from consensus_v3 import canonical

REGIONS = ('virginia1', 'virginia2', 'virginia3', 'ireland', 'tokyo', 'sydney', 'mumbai')
N, F, Q = 7, 2, 5

def sha(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def environment(stakes=None):
    stakes = [1]*N if stakes is None else stakes
    if len(stakes) != N or any(type(s) is not int or not 0 < s < 2**64 for s in stakes):
        raise ValueError('exactly seven positive integer stake weights required')
    keys = [Ed25519PrivateKey.from_private_bytes(hashlib.sha256(
        f'FW_REVISION2_RESEARCH_KEY:{i}'.encode()).digest()) for i in range(N)]
    snapshot = StakeSnapshot([{'validator_id': i, 'public_key': k.public_key().public_bytes_raw(),
                              'stake': stakes[i]} for i, k in enumerate(keys)])
    vdf = ResearchWesolowskiVDF.from_params(str(ROOT/'code/vdf_public_params.json'))
    return snapshot, keys, vdf

def make_plan(label, seed, T=1000, batch=1024, warmup=20, measured=250, stakes=None,
              timeout=20.0, withhold_every=0, duration=None):
    """Round-count plan by default. duration={'warmup_seconds','window_seconds',
    'stop_margin_rounds','tail_limit_seconds'} gives a fixed-duration plan: local
    warm-up by time, a fixed window starting at the next round start, and a common
    stop round chosen by the coordinator after every host has passed its cutoff."""
    if not isinstance(label, str) or not label or len(label.encode()) > 100:
        raise ValueError('nonempty UTF-8 label <=100 bytes required')
    if type(seed) is not bytes or len(seed) != 32: raise ValueError('32-byte seed required')
    if type(batch) is not int or not 1 <= batch <= 1024: raise ValueError('batch 1..1024')
    if duration is None:
        if type(warmup) is not int or not 0 <= warmup <= 100: raise ValueError('warmup 0..100')
        if type(measured) is not int or not 1 <= measured <= 10000: raise ValueError('measured 1..10000')
    else:
        if warmup != 0 or measured != 0: raise ValueError('duration plans use seconds, not round counts')
        if type(duration) is not dict or set(duration) != {'warmup_seconds','window_seconds',
                'stop_margin_rounds','tail_limit_seconds'}: raise ValueError('duration fields')
        for key, lo, hi in (('warmup_seconds',0,3600),('window_seconds',10,7200),
                            ('stop_margin_rounds',5,1000),('tail_limit_seconds',60,7200)):
            if type(duration[key]) is not int or not lo <= duration[key] <= hi:
                raise ValueError(f'{key} {lo}..{hi}')
    if type(timeout) not in (int, float) or not 0 < timeout <= 120: raise ValueError('timeout')
    if type(withhold_every) is not int or withhold_every < 0: raise ValueError('withhold interval')
    snapshot, _, vdf = environment(stakes)
    c = Chain(snapshot, vdf, label.encode(), seed, T, F)
    return {'version': 'revision2-linked-v3', 'n': N, 'f': F, 'q': Q,
            'regions': list(REGIONS), 'stakes': [snapshot.validator(i)['stake'] for i in range(N)],
            'genesis': c.genesis, 'snapshot': snapshot.to_dict(), 'batch': batch,
            'warmup_rounds': warmup, 'measured_rounds': measured, 'timeout_seconds': timeout,
            'round_max_seconds': 180, 'barrier_seconds': 180, 'frame_timeout_seconds': 30,
            'send_deadline_seconds': 90, 'withhold_every': withhold_every,
            'mode': 'rounds' if duration is None else 'duration',
            'duration': None if duration is None else dict(duration),
            'key_scope': 'PUBLIC DETERMINISTIC RESEARCH KEYS; not secure validator custody',
            'setup_scope': 'single-party research RSA setup; factor erasure not established'}

def validate_plan(plan):
    g = plan['genesis']
    rebuilt = make_plan(bytes.fromhex(g['chain']).decode(), bytes.fromhex(g['seed']),
                        g['T'], plan['batch'], plan['warmup_rounds'], plan['measured_rounds'],
                        plan['stakes'], plan['timeout_seconds'], plan['withhold_every'],
                        plan.get('duration'))
    if plan != rebuilt: raise ValueError('plan is not the canonical seven-validator configuration')
    return plan

def make_chain(plan, path=None):
    validate_plan(plan)
    snapshot, keys, vdf = environment(plan['stakes'])
    g = plan['genesis']
    c = Chain(snapshot, vdf, bytes.fromhex(g['chain']), bytes.fromhex(g['seed']), g['T'], F, path)
    return c, keys

def source_hashes():
    paths = list(ROOT.glob('*.py')) + list((ROOT/'code').glob('*.py'))
    paths += list((ROOT/'tests').glob('*.py'))
    paths += [ROOT/'code/vdf_public_params.json', ROOT/'requirements.txt']
    return {str(p.relative_to(ROOT)).replace('\\', '/'): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(paths)}
