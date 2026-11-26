"""Event counts by phase across all 40 paired arms (Section VII-A). Read-only. Usage: python3 paired_event_phases.py PAIRED_RESULTS.json"""
import json, collections, sys
p = json.load(open(sys.argv[1])); c = collections.Counter()
for r in p['run_reports']:
    for h in r['hosts'].values():
        for ph, kinds in h['events'].items():
            for k, n in kinds.items(): c[(ph, k)] += n
for k, v in sorted(c.items()): print(k, v)
