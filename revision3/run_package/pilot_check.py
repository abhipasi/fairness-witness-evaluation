"""Predeclared pilot acceptance check. The main campaign starts only if this passes.

The rules are fixed in this file (and therefore in the build hash) before launch.
Changing a threshold after seeing pilot data requires a new, recorded build.

The September defect (handler faults reaching the transport, and messages for
rounds not yet started being lost) cannot be matched by name: that code path no
longer exists. Its observable consequences are checked instead: no capacity
events, no connection closures, retries or envelope rejections inside any
measurement interval, and no unexpected view changes.

Expected versus unexpected recovery: in paired arms nothing is withheld, so any
round finalized above view 0 is unexpected. In W1024 runs, rounds with
(round+1) % withhold_every == 0 are withheld and must recover (view >= 1); every
other round must finalize in view 0. Recovery is a symptom, not a diagnosis;
an unexpected recovery fails the pilot so that it is investigated.
"""
import argparse
import datetime
import json
import shutil
import statistics
import sys
from pathlib import Path
from collect import collect
from configuration import REGIONS, sha

RULES = {
    'reach_failures': 0,
    'unexpected_recovery_rounds': 0,
    'missing_expected_recoveries': 0,
    'capacity_events_any_phase': 0,
    'connection_closures_during_measurement': 0,
    'send_retries_during_measurement': 0,
    'envelope_rejections_any_phase': 0,
    'paired_protocol_rejections_during_measurement': 0,
    'stop_barrier_timeouts': 0,
    'max_queue_fraction': 0.80, 'max_future_buffer_fraction': 0.80,
    'max_rss_fraction': 0.70, 'min_mem_available_fraction': 0.20,
    'min_disk_free_bytes_during_run': 5*1024**3,
    'duration_min_telemetry_coverage': 0.99, 'duration_max_telemetry_gap_seconds': 3.0,
    'archive_overhead_factor': 1.55,     # host-side zip on top of the run folder (measured ~0.54)
    'disk_reserve_fraction': 0.20, 'disk_reserve_bytes': 5*1024**3,
}


def utc(s): return datetime.datetime.fromisoformat(s)


def folder_bytes(path):
    return sum(p.stat().st_size for p in Path(path).rglob('*') if p.is_file())


def campaign_runs(root):
    root = Path(root); manifest = json.loads((root/'CAMPAIGN.json').read_text())
    if sha(manifest) != (root/'CAMPAIGN.sha256').read_text().strip(): raise ValueError('campaign pin '+str(root))
    return root, manifest


def check_run(folder, schema, failures, notes):
    name = folder.name
    attempt = json.loads((folder/'AWS_ATTEMPT.json').read_text()) if (folder/'AWS_ATTEMPT.json').exists() else {}
    if attempt.get('state') != 'validated':
        failures.append(f'{name}: attempt state {attempt.get("state")}'); return None
    c = collect(folder)  # re-validates the evidence
    plan = json.loads((folder/'plan.json').read_text())
    timings = json.loads((folder/'hosts'/REGIONS[0]/'timings.json').read_text())
    k = plan['withhold_every']
    expected = [bool(k) and (t['round']+1) % k == 0 for t in timings]
    unexpected = sum(1 for t, e in zip(timings, expected) if not e and t['final_view'] > 0)
    missing = sum(1 for t, e in zip(timings, expected) if e and t['final_view'] == 0)
    if unexpected > RULES['unexpected_recovery_rounds']: failures.append(f'{name}: {unexpected} unexpected recovery rounds')
    if missing > RULES['missing_expected_recoveries']: failures.append(f'{name}: {missing} withheld rounds finalized in view 0')
    for region, h in c['hosts'].items():
        ev = h['events']; during = ev['during_measurement']
        allphases = {}
        for phase in ev.values():
            for kind, n in phase.items(): allphases[kind] = allphases.get(kind, 0)+n
        checks = [('capacity_exceeded', allphases.get('capacity_exceeded', 0), 'capacity_events_any_phase'),
                  ('peer_connection_closed', during.get('peer_connection_closed', 0), 'connection_closures_during_measurement'),
                  ('send_retry', during.get('send_retry', 0), 'send_retries_during_measurement'),
                  ('envelope_rejected', allphases.get('envelope_rejected', 0), 'envelope_rejections_any_phase'),
                  ('stop_barrier_timeout', allphases.get('stop_barrier_timeout', 0), 'stop_barrier_timeouts')]
        if schema == 'paired':
            checks.append(('protocol_rejected', during.get('protocol_rejected', 0), 'paired_protocol_rejections_during_measurement'))
        for kind, n, rule in checks:
            if n > RULES[rule]: failures.append(f'{name}/{region}: {n} {kind}')
        t = h['telemetry']
        span = (h['measurement_end_ns']-h['measurement_begin_ns'])/1e9
        if t.get('samples_in_measurement', 0) == 0:
            # 1 Hz sampling cannot be required inside a window shorter than 3 s.
            if span >= 3: failures.append(f'{name}/{region}: no telemetry in a {span:.1f}-s measurement')
            else: notes.append(f'{name}/{region}: measurement only {span:.1f} s; telemetry limits not assessable')
        else:
            limits = (('max_queue_fraction', 'below'), ('max_future_buffer_fraction', 'below'),
                      ('max_rss_fraction', 'below'), ('min_mem_available_fraction', 'at_least'))
            for key, kind in limits:
                v = t.get(key)
                ok = v is not None and (v < RULES[key] if kind == 'below' else v >= RULES[key])
                if not ok: failures.append(f'{name}/{region}: {key}={v}')
            if (t.get('min_disk_free_bytes') or 0) < RULES['min_disk_free_bytes_during_run']:
                failures.append(f'{name}/{region}: disk free fell to {t.get("min_disk_free_bytes")}')
    if schema == 'duration':
        import duration_analysis
        s = duration_analysis.run_stability(folder)
        for region, h in s['hosts'].items():
            tel = h['telemetry']
            if tel['coverage'] < RULES['duration_min_telemetry_coverage'] or tel['max_gap_seconds'] > RULES['duration_max_telemetry_gap_seconds']:
                failures.append(f'{name}/{region}: telemetry coverage {tel["coverage"]:.4f}, gap {tel["max_gap_seconds"]:.2f} s')
        notes.append(f'{name}: stability (not a pilot criterion) = {s["stable"]}')
    rounds = len(timings)
    host_bytes = max(folder_bytes(folder/'hosts'/r) for r in REGIONS)
    wall = (utc(attempt['finished_utc'])-utc(attempt['started_utc'])).total_seconds()
    round_s = statistics.mean((t['final_persisted_ns']-t['start_ns'])/1e9 for t in timings)
    return {'run': name, 'T': plan['genesis']['T'], 'rounds': rounds, 'bytes_per_round_per_host': host_bytes/rounds,
            'mean_round_seconds': round_s, 'wall_seconds': wall, 'overhead_seconds': max(0.0, wall-rounds*round_s),
            'unexpected_recovery_rounds': unexpected, 'expected_recoveries': sum(expected)}


def main(argv=None):
    a = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    a.add_argument('--paired', type=Path, required=True, help='pilot paired campaign folder')
    a.add_argument('--duration', type=Path, required=True, help='pilot duration campaign folder')
    a.add_argument('--main-blocks', type=int, default=20); a.add_argument('--main-warmup', type=int, default=20)
    a.add_argument('--main-measured', type=int, default=250); a.add_argument('--main-duration-runs', type=int, default=5)
    a.add_argument('--main-window-seconds', type=int, default=1800); a.add_argument('--main-warmup-seconds', type=int, default=300)
    a.add_argument('--out', type=Path, required=True)
    args = a.parse_args(argv)
    failures, notes, runs = [], [], []
    root, manifest = campaign_runs(args.paired)
    droot, dman = campaign_runs(args.duration)
    if dman['source_sha256'] != manifest['source_sha256']: failures.append('pilot paired and duration campaigns used different builds')
    for r in (root, droot):
        role = r/'CAMPAIGN_ROLE.json'
        if not role.exists() or json.loads(role.read_text()) != {'role': 'pilot'}:
            failures.append(f'{r.name}: not run with --pilot')
    reach = sorted(root.glob('REACH_*.json'))
    if not reach: failures.append('no REACH_*.json in the pilot campaign (reachability not checked)')
    else:
        n = len(json.loads(reach[-1].read_text())['failures'])
        if n > RULES['reach_failures']: failures.append(f'reachability: {n} failed directions')
    status = root/'PAIRED_STATUS.json'
    if not status.exists() or json.loads(status.read_text()).get('state') != 'validated':
        failures.append('paired pilot analysis not validated')
    for e in manifest['runs']:
        r = check_run(root/e['directory'], 'paired', failures, notes)
        if r: runs.append(r)
    for e in dman['runs']:
        r = check_run(droot/e['directory'], 'duration', failures, notes)
        if r: runs.append(r)
    pre = sorted(root.glob('*/AWS_PREFLIGHT.json'))+sorted(droot.glob('*/AWS_PREFLIGHT.json'))
    preflight = json.loads(pre[-1].read_text()) if pre else None
    if not preflight or len(preflight) != 7 or any(k not in r for r in preflight
                                                  for k in ('disk_free_bytes', 'disk_total_bytes', 'hostname')):
        failures.append('missing or incomplete seven-host preflight records; disk projection cannot be checked')
        preflight = None
    launch = json.loads((root/manifest['runs'][0]['directory']/f'launch_{REGIONS[0]}.json').read_text())
    binding = {'source_sha256': manifest['source_sha256'],
               'endpoints': [{k: h[k] for k in ('region', 'host', 'port')} for h in launch['hosts']],
               'hostnames': [r['hostname'] for r in preflight] if preflight else None}
    # Projections for the main campaign (reported; disk is a criterion).
    projection = {}
    if runs:
        def pick(T): return [r for r in runs if r['T'] == T]
        low, paced = pick(1000), pick(95000)
        if low and paced:
            per_arm_rounds = args.main_warmup+args.main_measured
            def arm_seconds(group): return statistics.mean(r['overhead_seconds'] for r in group)+per_arm_rounds*statistics.mean(r['mean_round_seconds'] for r in group)
            paired_h = args.main_blocks*(arm_seconds(low)+arm_seconds(paced))/3600
            paced_round = statistics.mean(r['mean_round_seconds'] for r in paced)
            dur_rounds = int((args.main_warmup_seconds+args.main_window_seconds)/paced_round)+40
            dur_h = args.main_duration_runs*(args.main_warmup_seconds+args.main_window_seconds+40*paced_round+
                                             statistics.mean(r['overhead_seconds'] for r in paced))/3600
            bpr = max(r['bytes_per_round_per_host'] for r in runs)
            host_bytes = (2*args.main_blocks*per_arm_rounds+args.main_duration_runs*dur_rounds)*bpr*RULES['archive_overhead_factor']
            projection = {'paired_hours': paired_h, 'duration_hours': dur_h, 'bytes_per_round_per_host': bpr,
                          'projected_bytes_per_host': host_bytes, 'projected_controller_bytes': 7*host_bytes,
                          'note': 'estimates from pilot timings; add setup and any recovery time'}
            if preflight:
                for region, r in zip(REGIONS, preflight):
                    reserve = max(RULES['disk_reserve_bytes'], RULES['disk_reserve_fraction']*r['disk_total_bytes'])
                    if r['disk_free_bytes']-host_bytes < reserve:
                        failures.append(f'disk: {region} has {r["disk_free_bytes"]/2**30:.1f} GiB free; main campaign needs '
                                        f'~{host_bytes/2**30:.1f} GiB plus a {reserve/2**30:.1f} GiB reserve')
            local = shutil.disk_usage(root).free
            if local < 7*host_bytes: failures.append(f'disk: controller has {local/2**30:.1f} GiB free; main campaign needs ~{7*host_bytes/2**30:.1f} GiB')
        else:
            failures.append('pilot lacks a validated low and a validated paced arm')
    result = {'pass': not failures, 'failures': failures, 'notes': notes, 'rules': RULES, 'rules_sha256': sha(RULES),
              'binding': binding,
              'runs': runs, 'projection': projection,
              'scope': 'pilot engineering gate; pilot runs are not publication evidence'}
    args.out.write_text(json.dumps(result, indent=2))
    print('PILOT PASSED' if result['pass'] else 'PILOT FAILED:\n  '+'\n  '.join(failures))
    if projection:
        print(f"Projected main campaign: paired ~{projection['paired_hours']:.1f} h, duration ~{projection['duration_hours']:.1f} h, "
              f"~{projection['projected_bytes_per_host']/2**30:.1f} GiB per worker, ~{projection['projected_controller_bytes']/2**30:.0f} GiB on the controller")
    return 0 if result['pass'] else 1


if __name__ == '__main__':
    sys.exit(main())
