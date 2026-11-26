"""Exploratory, descriptive: sensitivity of the primary 60-s-bin trend statistic to bin alignment.
For offsets o = 0..59 s the bins start at window_start+o; 29 complete bins (1,740 s) are used for o>0
and the predeclared 30 bins for o=0. Read-only."""
import json, statistics, sys
from pathlib import Path
root = Path(sys.argv[1]); G = 10**9
def slope(ys):
    xs = range(len(ys)); mx = statistics.mean(xs); my = statistics.mean(ys)
    return sum((x-mx)*(y-my) for x, y in zip(xs, ys))/sum((x-mx)**2 for x in xs)
print('run host | o=0 (predeclared) | min..max over offsets | median | share of offsets with |trend|<=5%')
for run in sorted((root/'duration_main').glob('d_w1024_r0*')):
    for h in sorted((run/'hosts').iterdir()):
        s = json.load(open(h/'summary.json')); ws, we = s['window_start_ns'], s['window_end_ns']
        t = json.load(open(h/'timings.json')); batch = t[0]['count']
        fin = [x['final_persisted_ns'] for x in t if x['start_ns'] >= ws and x['final_persisted_ns'] <= we]
        vals = []
        for o in range(60):
            nb = 30 if o == 0 else 29
            bins = [sum(1 for f in fin if ws+(o+i*60)*G <= f < ws+(o+(i+1)*60)*G)*batch/60 for i in range(nb)]
            vals.append(slope(bins)*nb/statistics.mean(bins))
        ok = sum(abs(v) <= 0.05 for v in vals)/len(vals)
        print(f"{run.name} {h.name:9s} | {vals[0]:+.3f} | {min(vals):+.3f}..{max(vals):+.3f} | {statistics.median(vals):+.3f} | {ok:.2f}")
