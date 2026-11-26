"""Predeclared stability checks for fixed-duration runs.

The rules below are frozen in source (and therefore in the build hash) before any
launch. They restate the historical campaign's operational definition:
  1. every overlapping 300-s sub-window, stepped every 60 s, is within +/-10% of
     the host's full-window rate;
  2. |OLS fitted change over the 30 one-minute bins| / mean bin rate <= 5%,
     evaluated over 30 minutes (slope per minute x 30);
  3. resources inside the window: RSS < 70% of RAM, available RAM >= 20%, queues
     and the future-message buffer < 80% of their limits, zero capacity events,
     disk headroom >= 20% and >= 5 GiB;
  4. >= 99% of measurement-relative one-second telemetry buckets occupied and no
     gap between samples (including window edges) above 3 s;
  5. collected evidence validates.
A run is stable only if all seven hosts pass all checks. Two runs do not establish
five-run stability, and seven-voter runs are not interchangeable with the
historical n=48 runs.
"""
import argparse
import json
import statistics
from pathlib import Path
from collect import collect, read_jsonl
from configuration import REGIONS, sha

RULES = {'sub_window_seconds': 300, 'sub_window_step_seconds': 60, 'sub_window_tolerance': 0.10,
         'bin_seconds': 60, 'max_fitted_change': 0.05, 'max_rss_fraction': 0.70,
         'min_mem_available_fraction': 0.20, 'max_queue_fraction': 0.80, 'max_future_buffer_fraction': 0.80,
         'min_disk_free_fraction': 0.20, 'min_disk_free_bytes': 5*1024**3,
         'min_telemetry_coverage': 0.99, 'max_telemetry_gap_seconds': 3.0}


def ols_slope(ys):
    xs = range(len(ys)); mx = statistics.mean(xs); my = statistics.mean(ys)
    den = sum((x-mx)**2 for x in xs)
    return sum((x-mx)*(y-my) for x, y in zip(xs, ys))/den


def host_checks(folder, report, plan):
    ws, we = report['measurement_begin_ns'], report['measurement_end_ns']
    W = plan['duration']['window_seconds']; batch = plan['batch']; G = 10**9
    timings = json.loads((folder/'timings.json').read_text())
    finals = [t['final_persisted_ns'] for t in timings if t['start_ns'] >= ws and t['final_persisted_ns'] <= we]
    full = report['payloads_per_second']; out = {}
    # 1. Overlapping sub-windows.
    S, step = RULES['sub_window_seconds'], RULES['sub_window_step_seconds']
    subs = []
    if W >= S:
        for k in range((W-S)//step+1):
            a = ws+k*step*G; b = a+S*G
            subs.append(sum(1 for f in finals if a <= f < b)*batch/S)
    dev = [abs(r/full-1) for r in subs] if full else [float('inf')]
    out['sub_windows'] = {'count': len(subs), 'max_relative_deviation': max(dev, default=None),
                          'pass': bool(subs) and full > 0 and max(dev) <= RULES['sub_window_tolerance']}
    # 2. OLS over one-minute bins.
    B = RULES['bin_seconds']; nb = W//B
    bins = [sum(1 for f in finals if ws+i*B*G <= f < ws+(i+1)*B*G)*batch/B for i in range(nb)]
    if nb >= 2 and statistics.mean(bins) > 0:
        change = ols_slope(bins)*nb/statistics.mean(bins)
        out['trend'] = {'bins': nb, 'fitted_change': change, 'pass': abs(change) <= RULES['max_fitted_change']}
    else:
        out['trend'] = {'bins': nb, 'fitted_change': None, 'pass': False}
    # 3. Resources and capacity events inside the window.
    t = report['telemetry']; capacity = report['events']['during_measurement'].get('capacity_exceeded', 0)
    def le(v, limit): return v is not None and v < limit
    def ge(v, limit): return v is not None and v >= limit
    res = {'max_rss_fraction': t.get('max_rss_fraction'), 'min_mem_available_fraction': t.get('min_mem_available_fraction'),
           'max_queue_fraction': t.get('max_queue_fraction'), 'max_future_buffer_fraction': t.get('max_future_buffer_fraction'),
           'min_disk_free_fraction': t.get('min_disk_free_fraction'), 'min_disk_free_bytes': t.get('min_disk_free_bytes'),
           'capacity_events': capacity}
    res['pass'] = (le(res['max_rss_fraction'], RULES['max_rss_fraction']) and
                   ge(res['min_mem_available_fraction'], RULES['min_mem_available_fraction']) and
                   le(res['max_queue_fraction'], RULES['max_queue_fraction']) and
                   le(res['max_future_buffer_fraction'], RULES['max_future_buffer_fraction']) and
                   ge(res['min_disk_free_fraction'], RULES['min_disk_free_fraction']) and
                   ge(res['min_disk_free_bytes'], RULES['min_disk_free_bytes']) and capacity == 0)
    out['resources'] = res
    # 4. Telemetry coverage and gaps.
    samples = [s['time_ns'] for s in read_jsonl(folder/'telemetry.jsonl') if 'error' not in s]
    inside = sorted(s for s in samples if ws <= s < we)
    buckets = {(s-ws)//G for s in inside}
    edges = [ws]+inside+[we]
    gap = max((b-a)/G for a, b in zip(edges, edges[1:]))
    coverage = len(buckets)/W
    out['telemetry'] = {'coverage': coverage, 'max_gap_seconds': gap,
                        'pass': coverage >= RULES['min_telemetry_coverage'] and gap <= RULES['max_telemetry_gap_seconds']}
    out['pass'] = all(out[k]['pass'] for k in ('sub_windows', 'trend', 'resources', 'telemetry'))
    return out


def run_stability(root):
    root = Path(root); result = collect(root)  # 5. artefact validity (fail-closed).
    if result['mode'] != 'duration': raise ValueError('not a fixed-duration run')
    plan = json.loads((root/'plan.json').read_text())
    hosts = {r: host_checks(root/'hosts'/r, result['hosts'][r], plan) for r in REGIONS}
    out = {'rules': RULES, 'rules_sha256': sha(RULES), 'artifact_valid': True, 'hosts': hosts,
           'stable': all(h['pass'] for h in hosts.values()),
           'minimum_host_payloads_per_second': result['minimum_host_payloads_per_second'],
           'withhold_every': plan['withhold_every'], 'batch': plan['batch'], 'T': plan['genesis']['T'],
           'scope': 'one fixed-duration run on seven voters; not a five-run stability result'}
    (root/'DURATION_STABILITY.json').write_text(json.dumps(out, indent=2))
    return out


def analyze_campaign(root):
    """Every planned attempt is retained. The primary count is stable FIRST attempts out of the
    planned repetitions; failed attempts count as not stable; replacements are listed separately
    and never counted toward the primary figure."""
    root = Path(root); manifest = json.loads((root/'CAMPAIGN.json').read_text())
    if sha(manifest) != (root/'CAMPAIGN.sha256').read_text().strip(): raise ValueError('campaign pin')
    if manifest['schema'] != 'FW_DURATION_CAMPAIGN_V1': raise ValueError('not a duration campaign')
    log_path = root/'ATTEMPTS.jsonl'
    log = [json.loads(l) for l in log_path.read_text().splitlines() if l.strip()] if log_path.exists() else []
    runs = []
    for entry in manifest['runs']:
        folder = root/entry['directory']
        if folder.resolve().parent != root.resolve(): raise ValueError('run path escapes campaign')
        if sha(json.loads((folder/'plan.json').read_text())) != entry['plan_pin']: raise ValueError('changed run plan')
        attempt = json.loads((folder/'AWS_ATTEMPT.json').read_text()) if (folder/'AWS_ATTEMPT.json').exists() else {}
        current = {'attempt': attempt.get('attempt', 1), 'state': attempt.get('state', 'not run'),
                   'error': attempt.get('error'), 'stable': None, 'minimum_host_payloads_per_second': None}
        if current['state'] == 'validated':
            s = run_stability(folder)
            current.update(stable=s['stable'], minimum_host_payloads_per_second=s['minimum_host_payloads_per_second'])
        earlier = [{'attempt': r['replaced_attempt'], 'state': r['previous_state'], 'error': r['previous_error'],
                    'stable': False, 'archived_as': r['archived_as']} for r in log if r['run'] == entry['directory']]
        attempts = sorted(earlier+[current], key=lambda x: x['attempt'])
        runs.append({'directory': entry['directory'], 'profile': entry['profile'], 'repetition': entry['repetition'],
                     'first_attempt': attempts[0], 'replacements': attempts[1:]})
    first = [r['first_attempt'] for r in runs]
    repl = [x for r in runs for x in r['replacements']]
    out = {'planned_repetitions': len(runs),
           'first_attempts_validated': sum(1 for x in first if x['state'] == 'validated'),
           'first_attempts_stable': sum(1 for x in first if x['stable'] is True),
           'first_attempts_failed': sum(1 for x in first if x['state'] not in ('validated', 'not run')),
           'first_attempts_not_run': sum(1 for x in first if x['state'] == 'not run'),
           'replacement_attempts': len(repl), 'replacements_stable': sum(1 for x in repl if x['stable'] is True),
           'runs': runs, 'rules_sha256': sha(RULES),
           'counting_rule': ('primary figure = stable first attempts / planned repetitions; failed attempts count '
                             'as not stable; replacements reported separately, never added to the primary figure'),
           'scope': manifest['scope']+'; reports k of N planned runs meeting the predeclared criteria, '
                    'not a general reliability guarantee'}
    (root/'DURATION_RESULTS.json').write_text(json.dumps(out, indent=2))
    return out


if __name__ == '__main__':
    p = argparse.ArgumentParser(); p.add_argument('root', type=Path); p.add_argument('--run', action='store_true',
        help='analyse a single run folder instead of a campaign'); a = p.parse_args()
    print(json.dumps(run_stability(a.root) if a.run else analyze_campaign(a.root), indent=2))
