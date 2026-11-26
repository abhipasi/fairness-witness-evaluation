"""Five-source verification comparison, reported per source (Table V). Read-only.
Usage: python3 verification_sources.py virginia1.json ireland.json sydney.json tokyo.json mumbai.json"""
import json, sys
rows = []
for f in sys.argv[1:]:
    d = json.load(open(f)); src = d['source']['host_dir']
    P = {(x['length'], p['path'], p.get('position')): p for x in d['lengths'] for p in x['paths']}
    fr = {L: P[(L, 'full_replay', None)]['median_ms'] for L in (10, 30, 100)}
    e = P[(100, 'full_replay', None)]; ex = e['exclusive_median_ms']; tot = e['instrumented_median_ms']
    sh = {k: 100*v/tot for k, v in ex.items()}
    ok = all(len(p['uninstrumented_ms']) == 15 for p in P.values())
    rows.append({'source': src, 'samples_ok': ok,
        'full_replay_ms': fr, 'per_record_ms_L100': fr[100]/100,
        'suffix50_per_record_ms': P[(100, 'checkpoint_verify', 50)]['median_ms']/50,
        'last_record_ms': P[(100, 'checkpoint_verify', 99)]['median_ms'],
        'incremental_ms': P[(100, 'incremental_warm', None)]['median_ms'],
        'create_p99_ms': P[(100, 'checkpoint_create', 99)]['median_ms'],
        'vdf_ms_per_record_L100': ex['vdf_verification']/100,
        'share_pct': {k: round(v, 1) for k, v in sh.items()},
        'crypto_pct': round(sh['vdf_verification']+sh['signature_verification'], 1),
        'encoding_pct': round(sh['json_serialization']+sh['hex_serialization'], 1)})
for r in rows: print(json.dumps(r))
def rng(k, sub=None):
    v = [r[k][sub] if sub is not None else r[k] for r in rows]; return min(v), max(v)
print('RANGE full replay L10/30/100:', rng('full_replay_ms', 10), rng('full_replay_ms', 30), rng('full_replay_ms', 100))
for k in ('per_record_ms_L100', 'suffix50_per_record_ms', 'last_record_ms', 'incremental_ms', 'create_p99_ms', 'vdf_ms_per_record_L100', 'crypto_pct', 'encoding_pct'):
    print('RANGE', k, rng(k))
for s in ('vdf_verification', 'signature_verification', 'json_serialization', 'hex_serialization', 'other'):
    print('RANGE share', s, rng('share_pct', s))
