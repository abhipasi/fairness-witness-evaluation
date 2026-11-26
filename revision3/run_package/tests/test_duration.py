import json
import shutil
import pytest
from configuration import REGIONS
from collect import collect
from local_run import run_local
from prepare_campaign import prepare
from paired_analysis import analyze
import duration_analysis as da

G = 10**9


@pytest.fixture(scope='module')
def duration_run(tmp_path_factory):
    """Real seven-process loopback fixed-duration run (engineering check, not WAN)."""
    out = tmp_path_factory.mktemp('dur')/'run'
    duration = {'warmup_seconds': 2, 'window_seconds': 10, 'stop_margin_rounds': 10, 'tail_limit_seconds': 120}
    run_local(out, T=1000, batch=2, timeout=3.0, duration=duration)
    return out


def copy_run(src, dst):
    shutil.copytree(src, dst); return dst


def test_duration_run_accounting_validates(duration_run):
    result = collect(duration_run)
    assert result['mode'] == 'duration' and result['validated']
    finish = json.loads((duration_run/'hosts/FINISH').read_text())['stop_round']
    for region in REGIONS:
        s = json.loads((duration_run/'hosts'/region/'summary.json').read_text())
        t = json.loads((duration_run/'hosts'/region/'timings.json').read_text())
        assert s['rounds'] == finish == len(t)
        assert s['window_end_ns']-s['window_start_ns'] == 10*G
        inside = [x for x in t if x['start_ns'] >= s['window_start_ns'] and x['final_persisted_ns'] <= s['window_end_ns']]
        assert s['measured_rounds'] == len(inside) > 0
        assert abs(s['finalized_payloads_per_second']-len(inside)*2/10) < 1e-12
        # Warm-up and the post-cutoff tail exist and are excluded.
        assert t[0]['start_ns'] < s['window_start_ns'] and t[-1]['final_persisted_ns'] > s['window_end_ns']
        tele = (duration_run/'hosts'/region/'telemetry.jsonl').read_text().splitlines()
        assert len(tele) >= 10


@pytest.mark.parametrize('attack', ['window_start', 'finish', 'stop_round', 'rate', 'early_stop'])
def test_duration_tampering_rejected(duration_run, tmp_path, attack):
    run = copy_run(duration_run, tmp_path/'copy')
    p = run/'hosts/tokyo/summary.json'; s = json.loads(p.read_text())
    if attack == 'window_start':
        s['window_start_ns'] += G; s['window_end_ns'] += G; p.write_text(json.dumps(s))
    elif attack == 'finish':
        (run/'hosts/FINISH').write_text(json.dumps({'stop_round': s['stop_round']+1}))
    elif attack == 'stop_round':
        s['stop_round'] -= 1; s['rounds'] -= 1; p.write_text(json.dumps(s))
    elif attack == 'rate':
        s['finalized_payloads_per_second'] *= 1.1; p.write_text(json.dumps(s))
    else:  # pretend the host stopped before its cutoff
        t = json.loads((run/'hosts/tokyo/timings.json').read_text())
        s['window_end_ns'] = t[-1]['final_persisted_ns']+1; p.write_text(json.dumps(s))
    with pytest.raises(Exception): collect(run)


def test_stability_report_structure_on_real_run(duration_run, tmp_path):
    run = copy_run(duration_run, tmp_path/'copy')
    out = da.run_stability(run)
    assert out['artifact_valid'] is True and isinstance(out['stable'], bool)
    for h in out['hosts'].values():
        assert set(h) == {'sub_windows', 'trend', 'resources', 'telemetry', 'pass'}
        # A 10-s window cannot contain a 300-s sub-window, so it can never be called stable.
        assert h['sub_windows']['count'] == 0 and h['pass'] is False
        assert h['telemetry']['coverage'] >= 0.9


def synthetic_host(tmp_path, finals_per_second, gap_at=None):
    """A 1,800-s window with given finalization pattern and 1 Hz telemetry."""
    folder = tmp_path/'h'; folder.mkdir(parents=True)
    ws = 1000*G; W = 1800; rows = []; t = ws; r = 0
    while t < ws+W*G:
        rate = finals_per_second((t-ws)/G)
        step = int(G/rate)
        rows.append({'round': r, 'start_ns': t, 'final_persisted_ns': t+step-1}); t += step; r += 1
    tele = []
    for sec in range(W):
        if gap_at is not None and gap_at <= sec < gap_at+5: continue
        tele.append({'time_ns': ws+sec*G+1})
    (folder/'timings.json').write_text(json.dumps(rows))
    (folder/'telemetry.jsonl').write_text(''.join(json.dumps(x)+'\n' for x in tele))
    report = {'measurement_begin_ns': ws, 'measurement_end_ns': ws+W*G,
              'payloads_per_second': sum(1 for x in rows if x['final_persisted_ns'] <= ws+W*G)*1024/W,
              'telemetry': {'max_rss_fraction': .1, 'min_mem_available_fraction': .8, 'max_queue_fraction': 0,
                            'max_future_buffer_fraction': 0, 'min_disk_free_fraction': .7,
                            'min_disk_free_bytes': 50*2**30},
              'events': {'during_measurement': {}}}
    plan = {'batch': 1024, 'duration': {'window_seconds': W}}
    return folder, report, plan


def test_stability_rules_flat_run_passes(tmp_path):
    h = da.host_checks(*synthetic_host(tmp_path, lambda s: 0.3))
    assert h['sub_windows']['count'] == 26 and h['trend']['bins'] == 30
    assert h['pass'], h


def test_stability_rules_detect_trend_gap_and_resources(tmp_path):
    slow = da.host_checks(*synthetic_host(tmp_path, lambda s: 0.3*(1-0.08*s/1800)))
    assert not slow['trend']['pass'] and slow['trend']['fitted_change'] < -0.05
    folder, report, plan = synthetic_host(tmp_path/'g', lambda s: 0.3, gap_at=600)
    gap = da.host_checks(folder, report, plan)
    assert not gap['telemetry']['pass'] and gap['telemetry']['max_gap_seconds'] > 3
    report['telemetry']['min_disk_free_bytes'] = 4*2**30
    assert not da.host_checks(folder, report, plan)['resources']['pass']
    report['telemetry']['min_disk_free_bytes'] = 50*2**30; report['events']['during_measurement'] = {'capacity_exceeded': 1}
    assert not da.host_checks(folder, report, plan)['resources']['pass']


@pytest.fixture(scope='module')
def local_paired_campaign(tmp_path_factory):
    """Two real loopback blocks: prepare -> local execution -> paired analysis (not WAN)."""
    tmp = tmp_path_factory.mktemp('paired')
    hosts = [{'region': r, 'host': '127.0.0.1', 'port': 30000+i} for i, r in enumerate(REGIONS)]
    root = tmp/'campaign'; m = prepare(root, hosts, bytes(32), blocks=2, batch=2, measured=2, warmup=0)
    for entry in m['runs']:
        folder = root/entry['directory']; plan = json.loads((folder/'plan.json').read_text())
        local = tmp/('local_'+entry['directory']); run_local(local, plan=plan)
        shutil.copytree(local/'hosts', folder/'hosts')
        (folder/'AWS_ATTEMPT.json').write_text(json.dumps({'state': 'validated', 'attempt': 1,
            'started_utc': '2026-11-22T00:00:00+00:00', 'finished_utc': '2026-11-22T00:01:00+00:00'}))
    (root/'REACH_20261122T000000Z.json').write_text(json.dumps({'failures': []}))
    return root


def test_paired_campaign_level_statistics(local_paired_campaign):
    out = analyze(local_paired_campaign)
    c = out['campaign']
    assert c['minimum_host_rate_payloads_per_second']['ratio_paced_over_low']['blocks'] == 2
    assert c['median_round_latency_ms']['ratio_paced_over_low']['geometric_mean_ratio'] > 1
    assert set(c['recovery']) == {'low', 'paced'} and c['recovery']['low']['measured_rounds_per_block'] == [2, 2]
    assert 'events_during_measurement' in c and out['replaced_attempts'] == []


PREFLIGHT = [{'disk_free_bytes': 500*2**30, 'disk_total_bytes': 1000*2**30, 'hostname': 'ip-'+r} for r in REGIONS]


@pytest.fixture(scope='module')
def local_duration_pilot(tmp_path_factory):
    from prepare_campaign import prepare_duration
    tmp = tmp_path_factory.mktemp('dpilot')
    hosts = [{'region': r, 'host': '127.0.0.1', 'port': 30000+i} for i, r in enumerate(REGIONS)]
    root = tmp/'pilot_dur'
    m = prepare_duration(root, hosts, bytes(32), ('B256',), 1, T=1000, warmup_seconds=2, window_seconds=10,
                         stop_margin_rounds=5, tail_limit_seconds=120)
    folder = root/m['runs'][0]['directory']; plan = json.loads((folder/'plan.json').read_text())
    run_local(tmp/'local', plan=plan); shutil.copytree(tmp/'local/hosts', folder/'hosts')
    (folder/'AWS_ATTEMPT.json').write_text(json.dumps({'state': 'validated', 'attempt': 1,
        'started_utc': '2026-11-22T00:00:00+00:00', 'finished_utc': '2026-11-22T00:01:00+00:00'}))
    (folder/'AWS_PREFLIGHT.json').write_text(json.dumps(PREFLIGHT))
    (root/'CAMPAIGN_ROLE.json').write_text(json.dumps({'role': 'pilot'}))
    return root


def pilot_args(paired, duration, out): return ['--paired', str(paired), '--duration', str(duration), '--out', str(out)]


def test_pilot_check_passes_clean_pilot_and_binds_it(local_paired_campaign, local_duration_pilot, tmp_path, monkeypatch):
    import pilot_check
    analyze(local_paired_campaign)
    (local_paired_campaign/'CAMPAIGN_ROLE.json').write_text(json.dumps({'role': 'pilot'}))
    monkeypatch.setattr(pilot_check.shutil, 'disk_usage', lambda p: shutil._ntuple_diskusage(10**15, 0, 10**15))
    code = pilot_check.main(pilot_args(local_paired_campaign, local_duration_pilot, tmp_path/'ok.json'))
    r = json.loads((tmp_path/'ok.json').read_text())
    assert code == 0, r['failures']
    assert r['projection']['paired_hours'] > 0
    assert r['binding']['hostnames'] == ['ip-'+x for x in REGIONS] and len(r['binding']['endpoints']) == 7


@pytest.mark.parametrize('defect', ['send_retry', 'no_preflight', 'not_pilot_role'])
def test_pilot_check_fails_on_defect_or_missing_evidence(local_paired_campaign, local_duration_pilot, tmp_path, monkeypatch, defect):
    import pilot_check
    analyze(local_paired_campaign)
    (local_paired_campaign/'CAMPAIGN_ROLE.json').write_text(json.dumps({'role': 'pilot'}))
    monkeypatch.setattr(pilot_check.shutil, 'disk_usage', lambda p: shutil._ntuple_diskusage(10**15, 0, 10**15))
    paired = tmp_path/'p'; shutil.copytree(local_paired_campaign, paired)
    duration = tmp_path/'d'; shutil.copytree(local_duration_pilot, duration)
    if defect == 'send_retry':
        host = paired/'b00_low/hosts/tokyo'; t = json.loads((host/'timings.json').read_text())
        mid = (t[0]['start_ns']+t[-1]['final_persisted_ns'])//2
        with (host/'events.jsonl').open('a') as f: f.write(json.dumps({'time_ns': mid, 'kind': 'send_retry'})+'\n')
    elif defect == 'no_preflight':
        for f in duration.glob('*/AWS_PREFLIGHT.json'): f.unlink()
    else:
        (duration/'CAMPAIGN_ROLE.json').write_text(json.dumps({'role': 'main'}))
    assert pilot_check.main(pilot_args(paired, duration, tmp_path/'bad.json')) == 1
    failures = ' | '.join(json.loads((tmp_path/'bad.json').read_text())['failures'])
    assert {'send_retry': 'send_retry', 'no_preflight': 'preflight', 'not_pilot_role': '--pilot'}[defect] in failures


def test_profiler_wraps_every_decode_alias(local_paired_campaign):
    import checkpoint, verification_campaign, authenticated
    from profiling import Profile
    original = authenticated.decode
    with Profile():
        for module in (authenticated, checkpoint, verification_campaign):
            assert module.decode is not original and module.decode.__wrapped__ is original
    assert checkpoint.decode is original and verification_campaign.decode is original


def test_checkpoint_paths_attribute_json_decoding(local_paired_campaign, tmp_path):
    import verification_campaign as vc
    out = vc.run(local_paired_campaign/'b00_paced/hosts/tokyo', [2], 1, tmp_path/'v.json')
    for p in out['lengths'][0]['paths']:
        if p['path'] in ('checkpoint_verify', 'incremental_warm'):
            # decode() calls for the checkpoint, suffix and incremental record are counted as JSON work
            calls = p['profiled'][0]['calls'].get('json_decode', 0)
            assert calls >= (2 if p['path'] == 'checkpoint_verify' else 1), (p['path'], calls)


def test_duration_counting_keeps_first_attempts_and_labels_replacements(tmp_path, monkeypatch):
    from prepare_campaign import prepare_duration
    hosts = [{'region': r, 'host': '127.0.0.1', 'port': 30000+i} for i, r in enumerate(REGIONS)]
    root = tmp_path/'d'; prepare_duration(root, hosts, bytes(32), ('W1024',), 3)
    states = {'d_w1024_r01': ('validated', 1), 'd_w1024_r02': ('validated', 2), 'd_w1024_r03': ('failed', 1)}
    for name, (state, attempt) in states.items():
        (root/name/'AWS_ATTEMPT.json').write_text(json.dumps({'state': state, 'attempt': attempt, 'error': 'x'}))
    (root/'ATTEMPTS.jsonl').write_text(json.dumps({'run': 'd_w1024_r02', 'replaced_attempt': 1, 'previous_state': 'failed',
        'previous_error': 'disk', 'archived_as': 'failed_attempts/d_w1024_r02_attempt1', 'replacement_attempt': 2})+'\n')
    monkeypatch.setattr(da, 'run_stability', lambda folder: {'stable': True, 'minimum_host_payloads_per_second': 130.0})
    out = da.analyze_campaign(root)
    assert out['planned_repetitions'] == 3
    assert out['first_attempts_stable'] == 1 and out['first_attempts_failed'] == 2
    assert out['replacement_attempts'] == 1 and out['replacements_stable'] == 1
    r2 = out['runs'][1]
    assert r2['first_attempt']['state'] == 'failed' and r2['replacements'][0]['attempt'] == 2


def test_verification_comparison_reports_trust_creation_and_paths(tmp_path, local_paired_campaign):
    import verification_campaign as vc
    host = local_paired_campaign/'b00_paced/hosts/tokyo'
    out = vc.run(host, [2], 2, tmp_path/'v.json')
    paths = [(p['path'], p.get('position')) for p in out['lengths'][0]['paths']]
    assert paths == [('full_replay', None), ('checkpoint_create', 1), ('checkpoint_verify', 1), ('incremental_warm', None)]
    verify = out['lengths'][0]['paths'][2]
    assert verify['records_trusted'] == 1 and verify['records_verified'] == 1
    assert set(out['trust_model']) >= {'full_replay', 'checkpoint', 'checkpoint_creation', 'incremental_warm', 'not_measured'}
    for p in out['lengths'][0]['paths']:
        assert {'vdf_verification', 'signature_verification', 'json_serialization'} <= set(p['exclusive_median_ms'])
    with pytest.raises(ValueError): vc.run(host, [99], 1, tmp_path/'x.json')
