"""Same-input full replay, warm incremental, and externally pinned checkpoint costs."""
import argparse
import json
import statistics
import time
from pathlib import Path
import configuration
from authenticated import unpack, verify_bundle, load_anchor, canonical, digest
from checkpoint import checkpoint_from_verified_history, verify_suffix
from profiling import Profile
from production_vdf import ResearchWesolowskiVDF

def benchmark(bundle_path, anchor_pin, output, samples=30):
    if type(samples) is not int or not 1 <= samples <= 1000: raise ValueError('sample count 1..1000')
    raw = Path(bundle_path).read_bytes(); anchor, history = unpack(raw)
    if len(history) < 3: raise ValueError('at least three records for two nonempty suffix comparisons')
    vdf = ResearchWesolowskiVDF.from_params(str(configuration.ROOT/'code/vdf_public_params.json'))
    expected = verify_bundle(raw, anchor_pin, vdf, len(history)-1)
    scenarios = []
    scenarios.append(('full_replay', lambda: (lambda: verify_bundle(raw, anchor_pin, vdf, len(history)-1)),
                      len(raw), {'trust': 'external genesis anchor pin'}))
    for height in sorted({1, len(history)-1}):
        cp, pin = checkpoint_from_verified_history(anchor, anchor_pin, vdf, history[:height])
        suffix = canonical(history[height:])
        def prepare(cp=cp, pin=pin, suffix=suffix, height=height):
            return lambda: verify_suffix(anchor, anchor_pin, cp, pin, suffix, vdf, len(history)-1, height)
        scenarios.append((f'checkpoint_at_{height}', prepare, len(anchor)+len(cp)+len(suffix),
                          {'trust': 'external anchor AND checkpoint pins; checkpoint creation excluded',
                           'checkpoint_height': height, 'suffix_records': len(history)-height,
                           'bytes_scope': 'anchor + checkpoint JSON + suffix JSON, no transport framing'}))
    def prepare_incremental():
        c = load_anchor(anchor, anchor_pin, vdf)
        for record in history[:-1]: c._accept(record, False)
        # Prefix authentication is deliberately outside the timed update.
        record_raw = canonical(history[-1:])
        def update():
            from authenticated import decode
            record = decode(record_raw)[0]; c._accept(record, False)
            return {'accepted': True, 'round': len(history)-1, 'height': c.round,
                    'next_input': c.previous.hex(), 'final_digest': record['final']['fc']['digest'],
                    'snapshot': c.snapshot.commitment.hex()}
        return update
    scenarios.append(('incremental_warm', prepare_incremental, len(canonical(history[-1:])),
                      {'trust': 'previously verified in-memory state; initial sync excluded; no fsync'}))
    results = []
    for name, prepare, byte_count, scope in scenarios:
        assert prepare()() == expected
        plain = []; profiled = []
        for _ in range(samples):
            f = prepare(); started = time.perf_counter_ns(); result = f(); plain.append((time.perf_counter_ns()-started)/1e6)
            if result != expected: raise ValueError('verification disagreement')
            f = prepare()
            with Profile() as p: result = f()
            if result != expected: raise ValueError('instrumented verification disagreement')
            profiled.append(p.result())
        results.append({'path': name, 'encoded_bytes': byte_count, **scope, 'samples': samples,
                        'uninstrumented_ms': plain, 'profiled': profiled,
                        'median_ms': statistics.median(plain),
                        'instrumented_median_ms': statistics.median(x['total_ms'] for x in profiled)})
    report = {'input_sha256': digest(raw), 'history_records': len(history), 'results': results,
              'scope': 'local warm-process technical repetitions; not WAN/independent deployments',
              'serialization_scope': 'exclusive JSON decode/canonical encoding and hex conversion; integer-byte conversion/general hashing in other',
              'environment': {'python': __import__('sys').version, 'platform': __import__('platform').platform()}}
    Path(output).write_text(json.dumps(report, indent=2)); return report

if __name__ == '__main__':
    p = argparse.ArgumentParser(); p.add_argument('--bundle', required=True); p.add_argument('--anchor-pin', required=True)
    p.add_argument('--out', required=True); p.add_argument('--samples', type=int, default=30); a = p.parse_args()
    r = benchmark(a.bundle, a.anchor_pin, a.out, a.samples)
    print(json.dumps([{'path': x['path'], 'median_ms': x['median_ms']} for x in r['results']], indent=2))
