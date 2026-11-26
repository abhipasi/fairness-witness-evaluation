"""Fail-closed seven-host evidence validation and descriptive run analysis.

Scope of the checks: protocol histories are replayed and must agree across hosts;
timing records must be ordered and bound to the replayed records; summaries must
match the recomputed accounting. Timings, telemetry and event logs are written by
the hosts themselves; the collector cannot authenticate them. Archive and hash
the raw evidence immediately after each run.
"""
import argparse
import collections
import hashlib
import json
import math
import statistics
from pathlib import Path
from configuration import N, REGIONS, make_chain, sha, validate_plan
from linked import records
from authenticated import anchor_for

STAMPS = ('start_ns', 'body_generated_ns', 'vdf_done_ns', 'node_ready_ns', 'final_persisted_ns')


def percentile(values, p):
    if not values: return None
    values = sorted(values); x = (len(values)-1)*p
    lo = int(x); hi = min(lo+1, len(values)-1)
    return values[lo]+(values[hi]-values[lo])*(x-lo)


def analyze_rows(rows):
    latency = [(r['final_persisted_ns']-r['start_ns'])/1e6 for r in rows]
    clean = [v for v, r in zip(latency, rows) if r['final_view'] == 0]
    return {'rounds': len(rows), 'view_zero_rounds': len(clean), 'recovery_rounds': len(rows)-len(clean),
            'median_ms': statistics.median(latency), 'p95_ms': percentile(latency, .95),
            'view_zero_median_ms': statistics.median(clean) if clean else None,
            'view_zero_p95_ms': percentile(clean, .95),
            'vdf_median_ms': statistics.median((r['vdf_done_ns']-r['body_generated_ns'])/1e6 for r in rows)}


def read_jsonl(path):
    if not path.is_file(): raise ValueError('missing '+path.name)
    rows = []
    for line in path.read_text(encoding='utf-8').splitlines():
        if line.strip():
            row = json.loads(line)
            if type(row) is not dict or type(row.get('time_ns')) is not int: raise ValueError('malformed '+path.name)
            rows.append(row)
    return rows


def event_counts(events, begin, end):
    """Transport/protocol events split by the host's own measurement interval."""
    out = {'before_measurement': collections.Counter(), 'during_measurement': collections.Counter(),
           'after_measurement': collections.Counter()}
    for e in events:
        phase = ('before_measurement' if e['time_ns'] < begin else
                 'during_measurement' if e['time_ns'] <= end else 'after_measurement')
        out[phase][e.get('kind', '?')] += 1
    return {k: dict(sorted(v.items())) for k, v in out.items()}


def telemetry_summary(samples, begin, end):
    inside = [s for s in samples if begin <= s['time_ns'] <= end and 'error' not in s]
    def worst(key, fn):
        vals = [fn(s) for s in inside if s.get(key) is not None]
        return vals
    result = {'samples': len(samples), 'samples_in_measurement': len(inside),
              'sample_errors': sum(1 for s in samples if 'error' in s)}
    if inside:
        rss = worst('rss_bytes', lambda s: s['rss_bytes']/s['mem_total_bytes'] if s.get('mem_total_bytes') else None)
        avail = worst('mem_available_bytes', lambda s: s['mem_available_bytes']/s['mem_total_bytes'] if s.get('mem_total_bytes') else None)
        result.update({
            'max_rss_fraction': max([v for v in rss if v is not None], default=None),
            'min_mem_available_fraction': min([v for v in avail if v is not None], default=None),
            'max_queue_fraction': max(max(s['incoming_queue'], s['outgoing_queue_max'])/s['queue_limit'] for s in inside),
            'max_future_buffer_fraction': max(s['future_bytes']/s['future_bytes_limit'] for s in inside),
            'min_disk_free_bytes': min(s['disk_free_bytes'] for s in inside),
            'min_disk_free_fraction': min(s['disk_free_bytes']/s['disk_total_bytes'] for s in inside)})
    return result


def _finish_marker(root, region):
    for path in (root/'controller_logs'/region/'FINISH', root/'hosts'/'FINISH'):
        if path.is_file(): return json.loads(path.read_text())
    return None


def _collect(root):
    root = Path(root); plan = validate_plan(json.loads((root/'plan.json').read_text()))
    expected_sources = json.loads((root/'source_hashes.json').read_text())
    expected_pin = (root/'plan.sha256').read_text().strip()
    if sha(plan) != expected_pin: raise ValueError('collection plan pin mismatch')
    mode = plan.get('mode', 'rounds'); duration = plan.get('duration')
    reports = {}; heads = set(); all_digests = []; stop_rounds = set()
    chain, _ = make_chain(plan); anchor_for(chain.genesis, chain.snapshot)
    for index, region in enumerate(REGIONS):
        folder = root/'hosts'/region
        if not folder.is_dir(): raise ValueError('missing host '+region)
        provenance = json.loads((folder/'provenance.json').read_text())
        if (provenance['source_sha256'] != expected_sources or provenance['plan_pin'] != expected_pin or
                provenance['local_ids'] != [index] or provenance['index'] != index or
                provenance['n'] != 7 or provenance['f'] != 2 or provenance['q'] != 5):
            raise ValueError('host provenance mismatch '+region)
        if json.loads((folder/'end.json').read_text()) != {'failed': False}: raise ValueError('host failed '+region)
        if json.loads((folder/'status.json').read_text())['state'] != 'complete': raise ValueError('host incomplete')
        summary = json.loads((folder/'summary.json').read_text())
        if summary.get('mode', 'rounds') != mode: raise ValueError('summary mode mismatch '+region)
        if mode == 'rounds':
            total = plan['warmup_rounds']+plan['measured_rounds']
        else:
            total = summary.get('stop_round')
            if type(total) is not int or total < 1 or summary.get('rounds') != total:
                raise ValueError('duration stop round '+region)
            if _finish_marker(root, region) != {'stop_round': total}: raise ValueError('FINISH marker mismatch '+region)
            stop_rounds.add(total)
        journal = records(folder/'chain.jsonl')
        if journal[0] != {'genesis': plan['genesis']}: raise ValueError('genesis mismatch')
        history = journal[1:]
        if len(history) != total: raise ValueError('incomplete history')
        # Replay incrementally to avoid the full-bundle size cap for long campaigns.
        replay, _ = make_chain(plan)
        for record in history: replay._accept(record, False)
        heads.add(replay.previous.hex())
        timings = json.loads((folder/'timings.json').read_text())
        if len(timings) != total: raise ValueError('incomplete timings')
        previous_finish = -1
        for r, (t, record) in enumerate(zip(timings, history)):
            stamps = [t[k] for k in STAMPS]
            if (any(type(v) is not int for v in stamps) or stamps != sorted(stamps) or
                    stamps[0] < previous_finish or stamps[-1] <= stamps[0]): raise ValueError('invalid time sequence')
            previous_finish = stamps[-1]
            body = bytes.fromhex(record['final']['proposal']['value']['body'])
            if (t['round'] != r or t['count'] != plan['batch'] or len(body) != plan['batch']*256 or
                t['digest'] != record['final']['fc']['digest'] or
                t['final_view'] != record['final']['fc']['view'] or
                t['body_sha256'] != hashlib.sha256(body).hexdigest()): raise ValueError('timing/record mismatch')
        def close(a, b): return isinstance(a, (int, float)) and math.isfinite(a) and abs(a-b) <= 1e-9*max(1, abs(b))
        if mode == 'rounds':
            measured = timings[plan['warmup_rounds']:]
            begin, end = measured[0]['start_ns'], measured[-1]['final_persisted_ns']
            seconds = (end-begin)/1e9
            rate = len(measured)*plan['batch']/seconds
            if not close(summary.get('elapsed_seconds'), seconds): raise ValueError('summary mismatch '+region)
        else:
            started = summary.get('run_started_ns'); ws = summary.get('window_start_ns'); we = summary.get('window_end_ns')
            if any(type(v) is not int for v in (started, ws, we)) or started > timings[0]['start_ns']:
                raise ValueError('duration anchors '+region)
            first = next((t for t in timings if t['start_ns'] >= started+duration['warmup_seconds']*10**9), None)
            if first is None or ws != first['start_ns'] or we != ws+duration['window_seconds']*10**9:
                raise ValueError('window boundary '+region)
            if not any(t['final_persisted_ns'] >= we for t in timings):
                raise ValueError('host stopped before its window cutoff '+region)
            measured = [t for t in timings if t['start_ns'] >= ws and t['final_persisted_ns'] <= we]
            if not measured: raise ValueError('empty measurement window '+region)
            begin, end = ws, we
            rate = len(measured)*plan['batch']/duration['window_seconds']
            if summary.get('window_seconds') != duration['window_seconds']: raise ValueError('summary mismatch '+region)
        if (summary['complete'] is not True or summary['head'] != replay.previous.hex() or
                summary['rounds'] != total or summary['measured_rounds'] != len(measured) or
                summary['unique_payloads'] != len(measured)*plan['batch'] or
                not close(summary.get('finalized_payloads_per_second'), rate)): raise ValueError('summary mismatch '+region)
        events = read_jsonl(folder/'events.jsonl')
        telemetry = read_jsonl(folder/'telemetry.jsonl')
        reports[region] = {**analyze_rows(measured), 'payloads_per_second': rate,
                           'measurement_begin_ns': begin, 'measurement_end_ns': end,
                           'events': event_counts(events, begin, end),
                           'telemetry': telemetry_summary(telemetry, begin, end)}
        all_digests.append([r['final']['fc']['digest'] for r in history])
    if len(heads) != 1 or any(d != all_digests[0] for d in all_digests): raise ValueError('cross-host disagreement')
    if mode == 'duration' and len(stop_rounds) != 1: raise ValueError('hosts disagree on stop round')
    medians = [v['median_ms'] for v in reports.values()]
    clean = [v['view_zero_median_ms'] for v in reports.values()]
    result = {'validated': True, 'mode': mode, 'hosts': reports, 'plan_pin': expected_pin, 'n': N, 'f': 2, 'q': 5,
              'T': plan['genesis']['T'], 'batch': plan['batch'], 'measured_rounds': plan['measured_rounds'],
              'withhold_every': plan['withhold_every'], 'duration': duration,
              'minimum_host_payloads_per_second': min(v['payloads_per_second'] for v in reports.values()),
              'median_of_host_median_ms': statistics.median(medians),
              'between_host_median_spread_ms': max(medians)-min(medians),
              'view_zero_between_host_median_spread_ms': max(clean)-min(clean) if all(v is not None for v in clean) else None,
              'view_zero_conditioning': ('each host\'s own view-zero rounds; all hosts finalize identical records, '
                                         'so the view of each round is the same at every host'),
              'recovery_rounds_total': reports[REGIONS[0]]['recovery_rounds'],  # identical records at every host
              'common_head': next(iter(heads)),
              'scope': 'descriptive single run; hosts/rounds are not independent deployments; '
                       'timings, telemetry and event logs are host-reported and not authenticated'}
    environment = root/'ENVIRONMENT.json'
    result['environment'] = json.loads(environment.read_text()) if environment.exists() else {
        'kind': 'unverified', 'scope': 'physical deployment not established by collector'}
    (root/'COLLECTION.json').write_text(json.dumps(result, indent=2))
    hashes = {str(p.relative_to(root)).replace('\\','/'): hashlib.sha256(p.read_bytes()).hexdigest()
              for p in sorted(root.rglob('*')) if p.is_file() and p.name != 'FILES_SHA256.json'}
    (root/'FILES_SHA256.json').write_text(json.dumps(hashes, indent=2))
    return result


def collect(root):
    root = Path(root)
    status = root/'VALIDATION_STATUS.json'
    status.write_text(json.dumps({'state': 'checking'}))
    try:
        result = _collect(root)
    except Exception as exc:
        status.write_text(json.dumps({'state': 'failed', 'error': type(exc).__name__+': '+str(exc)}))
        raise
    status.write_text(json.dumps({'state': 'validated', 'plan_pin': result['plan_pin']}))
    # Include the final status, not the transient 'checking' value.
    hashes_path = root/'FILES_SHA256.json'
    hashes = json.loads(hashes_path.read_text())
    hashes['VALIDATION_STATUS.json'] = hashlib.sha256(status.read_bytes()).hexdigest()
    hashes_path.write_text(json.dumps(hashes, indent=2))
    return result

if __name__ == '__main__':
    parser = argparse.ArgumentParser(); parser.add_argument('run', type=Path); a = parser.parse_args()
    print(json.dumps(collect(a.run), indent=2))
