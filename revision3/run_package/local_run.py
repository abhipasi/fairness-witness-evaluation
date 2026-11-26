"""Seven real TCP worker processes on loopback. Never a WAN benchmark."""
import argparse
import hashlib
import json
import socket
import subprocess
import sys
import time
from pathlib import Path
from configuration import ROOT, REGIONS, make_plan, sha, source_hashes, validate_plan
from collect import collect

def run_local(output, T=1000, batch=2, rounds=3, warmup=1, withhold_every=0, timeout=3.0, plan=None, duration=None):
    if plan is None and duration is not None: rounds = warmup = 0
    plan = validate_plan(plan) if plan is not None else make_plan(
        'LOCAL_REVISION2_SMOKE', hashlib.sha256(b'local-smoke-seed').digest(),
        T, batch, warmup, rounds, timeout=timeout, withhold_every=withhold_every, duration=duration)
    rounds, warmup = plan['measured_rounds'], plan['warmup_rounds']
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    (output/'ENVIRONMENT.json').write_text(json.dumps({
        'kind': 'local_loopback', 'physical_hosts': 1, 'worker_processes': 7,
        'scope': 'shared-computer engineering validation; not independent WAN hosts'}, indent=2))
    (output/'plan.json').write_text(json.dumps(plan, indent=2)); (output/'plan.sha256').write_text(sha(plan))
    (output/'source_hashes.json').write_text(json.dumps(source_hashes(), indent=2))
    (output/'hosts').mkdir(); sockets = []; hosts = []
    for region in REGIONS:
        s = socket.socket(); s.bind(('127.0.0.1', 0)); sockets.append(s)
        hosts.append({'region': region, 'host': '127.0.0.1', 'port': s.getsockname()[1]})
    processes = []; streams = []
    try:
        for index, region in enumerate(REGIONS):
            launch = {'plan': plan, 'plan_pin': sha(plan), 'index': index, 'hosts': hosts,
                      'bind_host': '127.0.0.1',
                      'output': str(output/'hosts'/region)}
            config = output/f'launch_{region}.json'; config.write_text(json.dumps(launch, indent=2))
            sockets[index].close()
            stream = (output/f'process_{region}.log').open('w', encoding='utf-8'); streams.append(stream)
            processes.append(subprocess.Popen([sys.executable, str(ROOT/'worker.py'), '--config', str(config)],
                              cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT,
                              creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0)))
        deadline = time.monotonic()+plan['barrier_seconds']
        while True:
            states = [json.loads(p.read_text())['state'] if p.exists() else None
                      for p in [output/'hosts'/r/'status.json' for r in REGIONS]]
            if any(p.poll() is not None for p in processes) or 'failed' in states:
                raise RuntimeError('worker failed during start; see per-process logs')
            if states == ['ready']*7: break
            if time.monotonic() > deadline: raise TimeoutError('workers did not become ready')
            time.sleep(.05)
        (output/'hosts/START').touch()
        d = plan.get('duration')
        deadline = time.monotonic()+((rounds+warmup)*plan['round_max_seconds'] if d is None else
                                     d['warmup_seconds']+d['window_seconds']+d['tail_limit_seconds']+600)
        while True:
            reports = [json.loads((output/'hosts'/r/'status.json').read_text()) for r in REGIONS]
            states = [x['state'] for x in reports]
            if any(p.poll() is not None for p in processes) or 'failed' in states:
                raise RuntimeError('worker failed; retained run is not accepted')
            if states == ['complete']*7: break
            if d is not None and not (output/'hosts/FINISH').exists() and \
                    all(x in ('window_complete', 'complete') for x in states):
                stop = max(x['round'] for x in reports)+d['stop_margin_rounds']
                tmp = output/'hosts/FINISH.tmp'; tmp.write_text(json.dumps({'stop_round': stop}))
                tmp.replace(output/'hosts/FINISH')
            if time.monotonic() > deadline: raise TimeoutError('run exceeded limit')
            time.sleep(.05)
        (output/'hosts/STOP').touch()
        for process in processes:
            if process.wait(timeout=30) != 0: raise RuntimeError('worker exit failure')
        result = collect(output)
        result['environment'] = 'seven loopback processes on one computer, not WAN'
        (output/'LOCAL_RESULT.json').write_text(json.dumps(result, indent=2))
        return result
    finally:
        (output/'hosts/STOP').touch()
        for process in processes:
            if process.poll() is None:
                try: process.wait(timeout=5)
                except subprocess.TimeoutExpired: process.terminate(); process.wait(timeout=5)
        for stream in streams: stream.close()
        for s in sockets: s.close()

if __name__ == '__main__':
    p = argparse.ArgumentParser(); p.add_argument('--out', type=Path, required=True)
    p.add_argument('--T', type=int, default=1000); p.add_argument('--batch', type=int, default=2)
    p.add_argument('--rounds', type=int, default=3); p.add_argument('--warmup', type=int, default=1)
    p.add_argument('--withhold-every', type=int, default=0); p.add_argument('--timeout', type=float, default=3.)
    p.add_argument('--duration-warmup-seconds', type=int); p.add_argument('--duration-window-seconds', type=int)
    p.add_argument('--stop-margin-rounds', type=int, default=10); p.add_argument('--tail-limit-seconds', type=int, default=300)
    a = p.parse_args()
    duration = None if a.duration_window_seconds is None else {
        'warmup_seconds': a.duration_warmup_seconds or 0, 'window_seconds': a.duration_window_seconds,
        'stop_margin_rounds': a.stop_margin_rounds, 'tail_limit_seconds': a.tail_limit_seconds}
    print(json.dumps(run_local(a.out, a.T, a.batch, a.rounds, a.warmup, a.withhold_every, a.timeout,
                               duration=duration), indent=2))
