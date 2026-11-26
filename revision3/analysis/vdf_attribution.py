"""R1-1: is the paced between-host spread explained by per-host VDF evaluation time?
Reads PAIRED_RESULTS.json run_reports (per-host medians computed by collect.py) and the
raw timings for the stage decomposition. Read-only."""
import json, statistics, sys, math, random
from pathlib import Path

root = Path(sys.argv[1]); R = ['virginia1','virginia2','virginia3','ireland','tokyo','sydney','mumbai']
res = json.load(open(root/'paired_main/PAIRED_RESULTS.json'))
rep = {(r['block'], r['arm']): r for r in res['run_reports']}
blocks = res['blocks']

def corr(x, y): return statistics.correlation(x, y)

out = {}
for arm in ('low', 'paced'):
    spread_round, spread_vdf, corrs, slopes = [], [], [], []
    host_vdf = {h: [] for h in R}; host_round = {h: [] for h in R}
    for b in range(blocks):
        hosts = rep[(b, arm)]['hosts']
        rm = [hosts[h]['view_zero_median_ms'] for h in R]
        vm = [hosts[h]['vdf_median_ms'] for h in R]
        spread_round.append(max(rm)-min(rm)); spread_vdf.append(max(vm)-min(vm))
        corrs.append(corr(vm, rm))
        mv, mr = statistics.mean(vm), statistics.mean(rm)
        slopes.append(sum((a-mv)*(c-mr) for a, c in zip(vm, rm))/sum((a-mv)**2 for a in vm))
        for h, v, r in zip(R, vm, rm): host_vdf[h].append(v); host_round[h].append(r)
    out[arm] = {
        'median_between_host_round_spread_ms': statistics.median(spread_round),
        'median_between_host_vdf_spread_ms': statistics.median(spread_vdf),
        'median_ratio_vdf_spread_to_round_spread': statistics.median(v/r for v, r in zip(spread_vdf, spread_round)),
        'per_block_corr_vdf_vs_round_across_hosts': {'median': statistics.median(corrs), 'min': min(corrs), 'max': max(corrs)},
        'per_block_slope_round_on_vdf': {'median': statistics.median(slopes), 'min': min(slopes), 'max': max(slopes)},
        'host_median_vdf_ms_over_blocks': {h: round(statistics.median(v), 1) for h, v in host_vdf.items()},
        'host_median_round_ms_over_blocks': {h: round(statistics.median(v), 1) for h, v in host_round.items()},
    }

# Stage decomposition from raw timings (view-zero measured rounds, all hosts, all blocks).
stages = {'low': {}, 'paced': {}}
for arm in ('low', 'paced'):
    acc = {'body': [], 'vdf': [], 'node_ready': [], 'consensus': [], 'round': []}
    for b in range(blocks):
        for h in R:
            t = json.load(open(root/f'paired_main/b{b:02d}_{arm}/hosts/{h}/timings.json'))[20:]
            for x in t:
                if x['final_view']: continue
                acc['body'].append((x['body_generated_ns']-x['start_ns'])/1e6)
                acc['vdf'].append((x['vdf_done_ns']-x['body_generated_ns'])/1e6)
                acc['node_ready'].append((x['node_ready_ns']-x['vdf_done_ns'])/1e6)
                acc['consensus'].append((x['final_persisted_ns']-x['node_ready_ns'])/1e6)
                acc['round'].append((x['final_persisted_ns']-x['start_ns'])/1e6)
    stages[arm] = {k: round(statistics.median(v), 1) for k, v in acc.items()}
    stages[arm]['n_rounds'] = len(acc['round'])
out['stage_medians_ms'] = stages
print(json.dumps(out, indent=1))
