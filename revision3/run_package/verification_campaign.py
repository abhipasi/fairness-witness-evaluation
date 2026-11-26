"""Full-history versus checkpointed verification, on one recorded history.

Run after a campaign, on a validated host folder (anchor.json, anchor_pin.json,
chain.jsonl). Everything runs on one machine; repetitions are technical, not
independent deployments.

For each history length L, and checkpoint positions p (1 <= p < L):
  full_replay          verify anchor + records 0..L-1 from the external genesis pin
  checkpoint_create_p  verify records 0..p-1 in full, then emit the checkpoint
                       (creating a checkpoint costs a full replay of its prefix)
  checkpoint_verify_p  bootstrap from the externally pinned checkpoint and verify
                       records p..L-1 only (records 0..p-1 are trusted, not checked)
  incremental_warm     apply record L-1 to an already verified in-memory state
Each path is timed uninstrumented and, separately, with exclusive per-category
timers (VDF, Ed25519, JSON/canonical encoding, hex, other).
"""
import argparse
import json
import platform
import statistics
import sys
import time
from pathlib import Path
import configuration
from authenticated import pack, verify_bundle, load_anchor, canonical, digest, decode, MAX_BYTES
from checkpoint import checkpoint_from_verified_history, verify_suffix
from linked import records
from profiling import Profile
from production_vdf import ResearchWesolowskiVDF

TRUST_MODEL = {
    'full_replay': 'Trusts only the externally obtained genesis anchor pin (SHA-256 of the anchor: full '
                   'stake snapshot, genesis parameters, VDF parameter hash). Checks every record: chain '
                   'linkage, VDF output and proof, stake-interval leader, proposal, and the finality '
                   'certificate signatures against the snapshot.',
    'checkpoint': 'Trusts the genesis anchor pin AND a checkpoint pin that the caller obtained '
                  'independently (it is never taken from the bundle being checked). The checkpoint holds '
                  'the anchor pin, height p, the next VDF input, the VDF descriptor and the digest of '
                  'record p-1. Records 0..p-1 are not checked by the verifier: their VDF proofs, leader '
                  'derivations and certificates are trusted. Records p..L-1 receive the same checks as '
                  'full replay. The caller must also keep its own minimum height to refuse rollback.',
    'checkpoint_creation': 'Producing a checkpoint requires verifying its whole prefix (records 0..p-1) '
                           'exactly as full replay does, so its cost is reported separately and is not '
                           'free; whoever publishes the pin must be trusted to have done this.',
    'incremental_warm': 'Trusts an in-memory state that was verified earlier by this process; no restart, '
                        'no disk reload, no initial synchronisation in the timing.',
    'not_measured': 'Distributing or authenticating the checkpoint pin, network transfer, persistence and '
                    'fsync, process start-up.'}


def timed(make, samples, expected):
    plain, profiled = [], []
    for _ in range(samples):
        f = make(); t0 = time.perf_counter_ns(); result = f(); plain.append((time.perf_counter_ns()-t0)/1e6)
        if expected is not None and result != expected: raise ValueError('verification disagreement')
        f = make()
        with Profile() as p: result = f()
        if expected is not None and result != expected: raise ValueError('instrumented verification disagreement')
        profiled.append(p.result())
    categories = sorted({k for x in profiled for k in x['exclusive_ms']})
    return {'samples': samples, 'uninstrumented_ms': plain, 'median_ms': statistics.median(plain),
            'instrumented_median_ms': statistics.median(x['total_ms'] for x in profiled),
            'exclusive_median_ms': {k: statistics.median(x['exclusive_ms'].get(k, 0.0) for x in profiled)
                                    for k in categories},
            'profiled': profiled}


def positions_for(length):
    return sorted({p for p in (1, length//4, length//2, (3*length)//4, length-1) if 1 <= p < length})


def run(host_dir, lengths, samples, output):
    host = Path(host_dir)
    anchor = (host/'anchor.json').read_bytes()
    anchor_pin = json.loads((host/'anchor_pin.json').read_text())['sha256']
    history = records(host/'chain.jsonl')[1:]
    vdf = ResearchWesolowskiVDF.from_params(str(configuration.ROOT/'code/vdf_public_params.json'))
    if type(samples) is not int or not 1 <= samples <= 1000: raise ValueError('samples 1..1000')
    out = {'source': {'host_dir': str(host), 'anchor_pin': anchor_pin, 'records_available': len(history)},
           'trust_model': TRUST_MODEL, 'lengths': [],
           'scope': 'local technical repetitions on one machine; not WAN or independent deployments',
           'environment': {'python': sys.version, 'platform': platform.platform()}}
    for L in lengths:
        if type(L) is not int or not 2 <= L <= len(history): raise ValueError(f'length {L} outside 2..{len(history)}')
        prefix = history[:L]; raw = pack(anchor, prefix)
        if len(raw) > MAX_BYTES:
            raise ValueError(f'length {L}: bundle {len(raw)} bytes exceeds the verifier cap {MAX_BYTES}')
        expected = verify_bundle(raw, anchor_pin, vdf, L-1)
        entry = {'length': L, 'bundle_bytes': len(raw), 'bundle_sha256': digest(raw), 'paths': []}
        entry['paths'].append({'path': 'full_replay', 'encoded_bytes': len(raw),
                               **timed(lambda: (lambda: verify_bundle(raw, anchor_pin, vdf, L-1)), samples, expected)})
        for p in positions_for(L):
            cp, pin = checkpoint_from_verified_history(anchor, anchor_pin, vdf, prefix[:p])
            entry['paths'].append({'path': 'checkpoint_create', 'position': p, 'records_verified': p,
                                   'checkpoint_bytes': len(cp),
                                   **timed(lambda p=p: (lambda: checkpoint_from_verified_history(
                                       anchor, anchor_pin, vdf, prefix[:p])), samples, (cp, pin))})
            suffix = canonical(prefix[p:])
            entry['paths'].append({'path': 'checkpoint_verify', 'position': p, 'records_verified': L-p,
                                   'records_trusted': p, 'encoded_bytes': len(anchor)+len(cp)+len(suffix),
                                   **timed(lambda cp=cp, pin=pin, suffix=suffix, p=p: (lambda: verify_suffix(
                                       anchor, anchor_pin, cp, pin, suffix, vdf, L-1, p)), samples, expected)})
        def make_incremental():
            c = load_anchor(anchor, anchor_pin, vdf)
            for record in prefix[:-1]: c._accept(record, False)
            last = canonical(prefix[-1:])
            def update():
                record = decode(last)[0]; c._accept(record, False)
                return {'accepted': True, 'round': L-1, 'height': c.round, 'next_input': c.previous.hex(),
                        'final_digest': record['final']['fc']['digest'], 'snapshot': c.snapshot.commitment.hex()}
            return update
        entry['paths'].append({'path': 'incremental_warm', 'records_verified': 1,
                               'encoded_bytes': len(canonical(prefix[-1:])),
                               **timed(make_incremental, samples, expected)})
        out['lengths'].append(entry)
    Path(output).write_text(json.dumps(out, indent=2))
    return out


def summary(report):
    rows = []
    for e in report['lengths']:
        for p in e['paths']:
            rows.append({'length': e['length'], 'path': p['path'], 'position': p.get('position'),
                         'median_ms': round(p['median_ms'], 2),
                         **{k: round(v, 2) for k, v in p['exclusive_median_ms'].items()}})
    return rows


if __name__ == '__main__':
    a = argparse.ArgumentParser(); a.add_argument('--host-dir', required=True, type=Path)
    a.add_argument('--lengths', type=int, nargs='+', required=True); a.add_argument('--samples', type=int, default=15)
    a.add_argument('--out', required=True, type=Path); args = a.parse_args()
    if args.out.exists(): raise SystemExit('refusing to overwrite '+str(args.out))
    for row in summary(run(args.host_dir, args.lengths, args.samples, args.out)): print(json.dumps(row))
