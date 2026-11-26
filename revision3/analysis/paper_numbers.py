"""All remaining manuscript numbers from the results bundle. Read-only."""
import json, statistics, math, sys, random
from pathlib import Path
root = Path(sys.argv[1]); R = ['virginia1','virginia2','virginia3','ireland','tokyo','sydney','mumbai']
out = {}

# --- 1. Initial-selection share by host, paired blocks (equal stakes: 1/7 each) ---
def tcrit(df):  # two-sided 95% Student t, small table + fallback
    table = {19: 2.093024}
    return table[df]
share = {a: {h: [] for h in R} for a in ('low', 'paced')}
for b in range(20):
    for a in ('low', 'paced'):
        t = json.load(open(root/f'paired_main/b{b:02d}_{a}/hosts/virginia1/timings.json'))[20:]
        n = len(t)
        for i, h in enumerate(R):
            share[a][h].append(100*sum(1 for x in t if x['initial_leader'] == i)/n)
def wilcoxon_p(d):
    # exact two-sided signed-rank p (n=20, no zeros assumed; zeros dropped)
    d = [x for x in d if x != 0]; n = len(d)
    ranks = sorted(range(n), key=lambda i: abs(d[i]))
    r = [0]*n
    i = 0
    while i < n:
        j = i
        while j+1 < n and abs(d[ranks[j+1]]) == abs(d[ranks[i]]): j += 1
        avg = (i+j)/2+1
        for k in range(i, j+1): r[ranks[k]] = avg
        i = j+1
    wplus = sum(rk for rk, x in zip(r, d) if x > 0)
    # exact distribution by DP over doubled ranks (handles .5)
    rr = [int(round(2*x)) for x in r]; tot = sum(rr)
    dist = {0: 1}
    for x in rr:
        nd = {}
        for s, c in dist.items():
            nd[s] = nd.get(s, 0)+c; nd[s+x] = nd.get(s+x, 0)+c
        dist = nd
    W = int(round(2*wplus)); total = 2**n
    lo = sum(c for s, c in dist.items() if s <= W)/total; hi = sum(c for s, c in dist.items() if s >= W)/total
    return min(1.0, 2*min(lo, hi)), n
rows = []
for h in R:
    d = [p-l for p, l in zip(share['paced'][h], share['low'][h])]
    m = statistics.mean(d); sd = statistics.stdev(d); hw = tcrit(19)*sd/math.sqrt(20)
    p, n = wilcoxon_p(d)
    rows.append({'host': h, 'low_mean': statistics.mean(share['low'][h]), 'paced_mean': statistics.mean(share['paced'][h]),
                 'diff_paced_minus_low_pp': m, 'ci95': [m-hw, m+hw], 'wilcoxon_p': p, 'n_nonzero': n})
ps = sorted(range(7), key=lambda i: rows[i]['wilcoxon_p'])
adj = [None]*7; running = 0
for rank, i in enumerate(ps):
    running = max(running, min(1.0, (7-rank)*rows[i]['wilcoxon_p'])); adj[i] = running
for r, a in zip(rows, adj): r['holm_p'] = a
# pooled chi-square homogeneity (rounds, optimistic)
counts = {a: [round(sum(share[a][h])*250/100) for h in R] for a in ('low', 'paced')}
tot = [counts['low'][i]+counts['paced'][i] for i in range(7)]; N = sum(tot); col = {a: sum(counts[a]) for a in counts}
chi = sum((counts[a][i]-tot[i]*col[a]/N)**2/(tot[i]*col[a]/N) for a in counts for i in range(7))
out['selection_share'] = {'rows': rows, 'max_abs_ci_endpoint_pp': max(max(abs(x) for x in r['ci95']) for r in rows),
                          'min_holm_p': min(adj), 'pooled_chi2_df6': chi, 'cramers_v': math.sqrt(chi/N), 'counts': counts}

# --- 2. W1024 per run ---
d = json.load(open(root/'duration_main/DURATION_RESULTS.json'))
runs = []
for r in d['runs']:
    f = r['first_attempt']; folder = root/'duration_main'/r['directory']
    t = json.load(open(folder/'hosts/virginia1/timings.json')); plan = json.load(open(folder/'plan.json'))
    k = plan['withhold_every']
    withheld = [x for x in t if (x['round']+1) % k == 0]
    unexpected = sum(1 for x in t if (x['round']+1) % k and x['final_view'])
    s = json.load(open(folder/'hosts/virginia1/summary.json'))
    meas = s['measured_rounds']
    runs.append({'run': r['directory'], 'rate_min_host': f['minimum_host_payloads_per_second'], 'stable_primary': f['stable'],
                 'total_rounds': len(t), 'measured_rounds': meas, 'withheld_rounds': len(withheld),
                 'withheld_recovered_view1': sum(1 for x in withheld if x['final_view'] == 1),
                 'unexpected_recoveries': unexpected})
out['w1024'] = {'runs': runs, 'rate_mean': statistics.mean(x['rate_min_host'] for x in runs),
                'rate_range': [min(x['rate_min_host'] for x in runs), max(x['rate_min_host'] for x in runs)]}

# --- 3. Correctness counts across main campaigns ---
tot_rounds = tot_measured = 0; views = {}
for camp in ('paired_main', 'duration_main'):
    for folder in sorted((root/camp).glob('*_*')):
        if not (folder/'plan.json').exists(): continue
        t = json.load(open(folder/'hosts/virginia1/timings.json')); tot_rounds += len(t)
        for x in t: views[x['final_view']] = views.get(x['final_view'], 0)+1
out['correctness'] = {'finalised_rounds_main': tot_rounds, 'final_view_histogram': views,
                      'host_finality_observations': 7*tot_rounds}

# events across all main runs, all phases
ev = {}
for camp in ('paired_main', 'duration_main'):
    for e in (root/camp).glob('*/hosts/*/events.jsonl'):
        for line in open(e):
            k = json.loads(line).get('kind') or json.loads(line).get('event')
            ev[k] = ev.get(k, 0)+1
out['events_all_phases'] = ev

# --- 4. Record / anchor sizes ---
v = json.load(open(root/'VERIFICATION_COMPARISON.json'))
out['bundle_bytes'] = {x['length']: x['bundle_bytes'] for x in v['lengths']}
anchor = (root/'paired_main/b00_paced/hosts/virginia1/anchor.json').read_bytes()
out['anchor_bytes_raw_file'] = len(anchor)
L = v['lengths']; b = out['bundle_bytes']
out['per_record_bytes_from_bundles'] = (b[100]-b[10])/90
print(json.dumps(out, indent=1))
