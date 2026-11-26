"""Resource maxima across all phases of both main campaigns (Section VII-A). Read-only."""
import json, sys
from pathlib import Path
root = Path(sys.argv[1]); mx = {'queue': 0, 'future': 0, 'rss': 0}; mn = {'mem_avail': 1, 'disk_free': 1}
for camp in ('paired_main', 'duration_main'):
    for t in root.glob(f'{camp}/*/hosts/*/telemetry.jsonl'):
        for l in open(t):
            s = json.loads(l)
            if 'error' in s: continue
            mx['queue'] = max(mx['queue'], max(s['incoming_queue'], s['outgoing_queue_max'])/s['queue_limit'])
            mx['future'] = max(mx['future'], s['future_bytes']/s['future_bytes_limit'])
            mx['rss'] = max(mx['rss'], s['rss_bytes']/s['mem_total_bytes'])
            mn['mem_avail'] = min(mn['mem_avail'], s['mem_available_bytes']/s['mem_total_bytes'])
            mn['disk_free'] = min(mn['disk_free'], s['disk_free_bytes']/s['disk_total_bytes'])
print(mx, mn)
