"""Per-host stage medians (Table 4, Fig. 4). Read-only. Usage: python3 stages_per_host.py BUNDLE_DIR"""
import json, statistics, sys
from pathlib import Path
root = Path(sys.argv[1]); R = ['virginia1','virginia2','virginia3','ireland','tokyo','sydney','mumbai']
for arm in ('low', 'paced'):
    print(arm)
    for h in R:
        st = {'body': [], 'vdf': [], 'ready': [], 'consensus': []}
        for b in range(20):
            for x in json.load(open(root/f'paired_main/b{b:02d}_{arm}/hosts/{h}/timings.json'))[20:]:
                st['body'].append((x['body_generated_ns']-x['start_ns'])/1e6)
                st['vdf'].append((x['vdf_done_ns']-x['body_generated_ns'])/1e6)
                st['ready'].append((x['node_ready_ns']-x['vdf_done_ns'])/1e6)
                st['consensus'].append((x['final_persisted_ns']-x['node_ready_ns'])/1e6)
        print(f"  {h:9s}", {k: round(statistics.median(v), 1) for k, v in st.items()})
