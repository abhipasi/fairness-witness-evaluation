"""SECONDARY, cycle-aligned stability analysis for W1024 duration runs.

Pre-data addendum, written 26 November 2026 before any main duration run started.
It does NOT replace the predeclared rules in duration_analysis.py; the primary
result remains "k of 5 planned runs met the predeclared criteria".

Why: W1024 withholds the view-zero proposal every `withhold_every` rounds, so the
finalisation rate is periodic (about one 64-s cycle). The primary rules bin by
60 s and 300 s; those periods beat against the cycle and each 60-s bin holds only
about nine 1,024-payload rounds, so a perfectly periodic system can fail the
trend or sub-window rule. This analysis measures rate per withholding cycle.

Rules (per host, on the host's own clock; a run is stable only if all seven hosts pass):
  C0  at least 20 complete cycles inside the window;
  C1  every 5 consecutive complete cycles has a rate within +/-10% of the host's
      cycle-aligned window rate;
  C2  |OLS slope of per-cycle rate x number of cycles| / mean cycle rate <= 5%;
  C3  rules 3-5 of the primary analysis (resources, telemetry, evidence validity)
      pass, taken unchanged from DURATION_STABILITY.json.
A cycle ends at the finalisation of a withheld round ((round+1) % k == 0) and
contains exactly k rounds; only cycles whose two bounding withheld rounds both
finalise inside [window_start, window_end] count.

Read-only: it writes nothing into the campaign folders.
Usage: python3 secondary_stability.py duration_main > SECONDARY_STABILITY.json
"""
import json
import statistics
import sys
from pathlib import Path

REGIONS = ['virginia1', 'virginia2', 'virginia3', 'ireland', 'tokyo', 'sydney', 'mumbai']
RULES = {'min_cycles': 20, 'group_cycles': 5, 'group_tolerance': 0.10, 'max_fitted_change': 0.05}


def ols_slope(ys):
    xs = range(len(ys)); mx = statistics.mean(xs); my = statistics.mean(ys)
    return sum((x-mx)*(y-my) for x, y in zip(xs, ys))/sum((x-mx)**2 for x in xs)


def host_cycles(timings, ws, we, k, batch):
    ends = [t['final_persisted_ns'] for t in timings
            if (t['round']+1) % k == 0 and ws <= t['final_persisted_ns'] <= we]
    G = 1e9
    rates = [k*batch/((b-a)/G) for a, b in zip(ends, ends[1:])]
    out = {'cycles': len(rates)}
    out['C0'] = len(rates) >= RULES['min_cycles']
    if len(rates) < max(2, RULES['group_cycles']):
        out.update(C1=False, C2=False, window_rate=None); return out
    full = (len(rates)*k*batch)/((ends[-1]-ends[0])/G)
    n = RULES['group_cycles']
    groups = [n*k*batch/((ends[j+n]-ends[j])/G) for j in range(len(ends)-n)]
    dev = max(abs(g/full-1) for g in groups)
    change = ols_slope(rates)*len(rates)/statistics.mean(rates)
    out.update(window_rate=full, max_group_deviation=dev, C1=dev <= RULES['group_tolerance'],
               fitted_change=change, C2=abs(change) <= RULES['max_fitted_change'])
    return out


def run(folder):
    plan = json.loads((folder/'plan.json').read_text())
    k, batch = plan['withhold_every'], plan['batch']
    if not k: return {'run': folder.name, 'applicable': False}
    primary = folder/'DURATION_STABILITY.json'
    prim = json.loads(primary.read_text()) if primary.exists() else None
    hosts = {}
    for r in REGIONS:
        h = folder/'hosts'/r
        s = json.loads((h/'summary.json').read_text())
        t = json.loads((h/'timings.json').read_text())
        res = host_cycles(t, s['window_start_ns'], s['window_end_ns'], k, batch)
        if prim is None: res['C3'] = None
        else:
            ph = prim['hosts'][r]
            res['C3'] = bool(ph['resources']['pass'] and ph['telemetry']['pass'])
        res['pass'] = bool(res['C0'] and res['C1'] and res['C2'] and res['C3'])
        hosts[r] = res
    return {'run': folder.name, 'applicable': True, 'withhold_every': k,
            'primary_stable': prim.get('stable') if prim else None,
            'secondary_stable': all(h['pass'] for h in hosts.values()), 'hosts': hosts}


def main(root):
    root = Path(root)
    runs = [run(d) for d in sorted(root.iterdir()) if d.is_dir() and (d/'plan.json').exists()
            and (d/'hosts').exists()]
    applicable = [r for r in runs if r['applicable']]
    print(json.dumps({'analysis': 'SECONDARY cycle-aligned stability (pre-data addendum, 26 Nov 2026)',
                      'rules': RULES, 'primary_unchanged': True,
                      'secondary_stable_runs': sum(r['secondary_stable'] for r in applicable),
                      'runs_assessed': len(applicable), 'runs': runs}, indent=2))


if __name__ == '__main__':
    main(sys.argv[1])
