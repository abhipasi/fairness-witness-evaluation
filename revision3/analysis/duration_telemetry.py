"""W1024 telemetry spacing and empty buckets, and event classification (Section VII-F, VII-A). Read-only."""
import json, collections, sys
from pathlib import Path
root = Path(sys.argv[1]); G = 10**9
rej = collections.Counter(); closed = collections.Counter()
for run in sorted((root/'duration_main').glob('d_w1024_r0*')):
    k = json.load(open(run/'plan.json'))['withhold_every']
    for h in sorted((run/'hosts').iterdir()):
        s = json.load(open(h/'summary.json')); ws, we = s['window_start_ns'], s['window_end_ns']
        tel = sorted(x['time_ns'] for x in map(json.loads, open(h/'telemetry.jsonl')) if 'error' not in x and ws <= x['time_ns'] < we)
        errs = sum(1 for x in map(json.loads, open(h/'telemetry.jsonl')) if 'error' in x)
        gaps = [(b-a)/G for a, b in zip(tel, tel[1:])]
        empty = (we-ws)//G - len({(x-ws)//G for x in tel})
        print(f"{run.name} {h.name:9s} samples={len(tel)} errors={errs} gap_min={min(gaps):.3f} gap_max={max(gaps):.3f} empty_buckets={empty}")
        for l in open(h/'events.jsonl'):
            e = json.loads(l)
            if e['kind'] == 'protocol_rejected': rej[(e['message_type'], 'withheld' if (e['round']+1) % k == 0 else 'other')] += 1
            if e['kind'] == 'peer_connection_closed': closed['after_window' if e['time_ns'] > we else 'inside_or_before'] += 1
print('protocol rejections', dict(rej)); print('connection closures', dict(closed))
