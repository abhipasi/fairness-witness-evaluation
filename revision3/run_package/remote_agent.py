"""Linux host-side supervisor. Invoked through SSH by aws_run.py; no AWS API calls."""
import argparse
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import threading
import time
import zipfile
from pathlib import Path
from configuration import ROOT, REGIONS, sha, source_hashes, validate_plan
from transport import atomic_json


def within(base, name):
    path = (Path(base) / name).resolve()
    if path.parent != Path(base).resolve():
        raise ValueError('expected one direct child path')
    return path


def resource_sample(pid, folder):
    proc = Path('/proc')/str(pid)
    def read(name):
        try: return (proc/name).read_text()
        except (OSError, UnicodeError): return None
    return {'utc_ns':time.time_ns(),'monotonic_ns':time.monotonic_ns(),
            'disk_free_bytes':shutil.disk_usage(folder).free,
            'process_status':read('status'),'process_io':read('io'),'process_stat':read('stat')}


def supervise(config):
    launch = json.loads(Path(config).read_text())
    host = Path(launch['output']); run = host.parent.parent
    limit = launch['supervisor_seconds']; process = None
    deadline = time.monotonic() + limit
    outcome = {'state':'failed', 'error':'supervisor interrupted'}
    try:
        with (run/'worker.log').open('w') as log, (run/'resources.jsonl').open('w',buffering=1) as resources:
            process = subprocess.Popen([sys.executable, str(ROOT/'worker.py'), '--config', str(config)],
                                       stdout=log, stderr=subprocess.STDOUT)
            next_sample=0
            while process.poll() is None:
                if time.monotonic() >= next_sample:
                    sample=resource_sample(process.pid,run)
                    resources.write(json.dumps(sample)+'\n'); next_sample=time.monotonic()+5
                    if sample['disk_free_bytes'] < launch.get('min_free_bytes',1024**3):
                        raise RuntimeError('disk headroom exhausted')
                if time.monotonic() >= deadline:
                    raise TimeoutError('remote supervisor wall limit')
                time.sleep(.2)
            if process.returncode:
                raise RuntimeError('worker exited '+str(process.returncode))
        outcome = {'state':'exited', 'returncode':0}
    except BaseException as exc:
        outcome = {'state':'failed', 'error':str(exc)}
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try: process.wait(timeout=10)
            except subprocess.TimeoutExpired: process.kill(); process.wait()
        atomic_json(run/'supervisor.json', outcome)


REACH_TOKEN = b'FW-REACH-V1:'


def reach(index, hosts, seconds):
    """Bind this host's peer port and exchange a token with every other peer.

    A listener thread answers inbound tokens while the main thread connects out.
    Exits once all six outbound and all six inbound exchanges succeed (no peer
    still needs this listener) or when the deadline passes."""
    if type(index) is not int or not 0 <= index < 7 or len(hosts) != 7: raise ValueError('reach hosts')
    if type(seconds) not in (int, float) or not 5 <= seconds <= 600: raise ValueError('reach seconds 5..600')
    began = time.monotonic(); deadline = began+seconds
    listener = socket.create_server(('0.0.0.0', hosts[index]['port']), backlog=32)
    listener.settimeout(.2)
    inbound = set(); lock = threading.Lock(); stop = threading.Event()
    def serve():
        while not stop.is_set():
            try: conn, _ = listener.accept()
            except socket.timeout: continue
            except OSError: return
            try:
                conn.settimeout(3); data = conn.recv(64)
                if data.startswith(REACH_TOKEN):
                    sender = int(data[len(REACH_TOKEN):].decode())
                    if 0 <= sender < 7 and sender != index:
                        conn.sendall(b'OK')
                        with lock: inbound.add(sender)
            except (OSError, ValueError): pass
            finally: conn.close()
    server = threading.Thread(target=serve, daemon=True); server.start()
    outbound = {}; errors = {}
    try:
        while time.monotonic() < deadline:
            for j, h in enumerate(hosts):
                if j == index or j in outbound: continue
                try:
                    with socket.create_connection((h['host'], h['port']), timeout=2) as out:
                        out.settimeout(3); out.sendall(REACH_TOKEN+str(index).encode())
                        if out.recv(2) == b'OK': outbound[j] = round(time.monotonic()-began, 3)
                        else: raise OSError('no acknowledgement')
                except OSError as exc:
                    errors[str(j)] = repr(exc)
            with lock: heard = len(inbound)
            if len(outbound) == 6 and heard == 6: break
            time.sleep(.5)
    finally:
        stop.set(); server.join(timeout=2); listener.close()
    return {'index': index, 'outbound_seconds': {str(k): v for k, v in sorted(outbound.items())},
            'inbound_from': sorted(inbound),
            'last_errors': {k: v for k, v in errors.items() if int(k) not in outbound},
            'elapsed_seconds': round(time.monotonic()-began, 3)}


def write_finish(run, stop_round):
    if type(stop_round) is not int or stop_round < 1: raise ValueError('stop round')
    marker = run/'hosts'/'FINISH'
    if marker.exists():
        # Idempotent for a retried request; a different value is refused.
        if json.loads(marker.read_text()) != {'stop_round': stop_round}: raise ValueError('different FINISH exists')
        return {'stop_round': stop_round, 'already': True}
    atomic_json(marker, {'stop_round': stop_round})
    return {'stop_round': stop_round, 'already': False}


def execute(request):
    action = request['action']; base = ROOT.parent/'runs'
    if action == 'preflight':
        if sys.platform != 'linux': raise ValueError('remote hosts must use Linux')
        disk = shutil.disk_usage(ROOT)
        boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        return {'platform':platform.platform(), 'python':sys.version, 'hostname':platform.node(),
                'boot_id':boot, 'cpu_count':os.cpu_count(), 'disk_free_bytes':disk.free,
                'disk_total_bytes':disk.total,
                'utc_ns':time.time_ns(), 'meminfo':Path('/proc/meminfo').read_text(),
                'cpuinfo':Path('/proc/cpuinfo').read_text(),
                'source_sha256':source_hashes()}
    if action == 'reach':
        return reach(request['index'], request['hosts'], request['seconds'])
    run = within(base, request['run'])
    if action == 'exists':
        return {'exists': run.exists()}
    if action == 'launch':
        launch = request['launch']; validate_plan(launch['plan'])
        index = launch['index']
        if type(index) is not int or not 0 <= index < 7: raise ValueError('index')
        if launch['plan_pin'] != sha(launch['plan']): raise ValueError('plan pin')
        limit = request['limit_seconds']
        if type(limit) is not int or not 60 <= limit <= 86400: raise ValueError('wall limit 60..86400')
        run.mkdir(parents=True, exist_ok=False); (run/'hosts').mkdir()
        launch['output'] = str(run/'hosts'/REGIONS[index])
        launch['supervisor_seconds'] = limit
        config = run/'launch.json'; atomic_json(config, launch)
        atomic_json(run/'supervisor.json', {'state':'starting'})
        with (run/'supervisor.log').open('w') as log:
            proc = subprocess.Popen([sys.executable, str(ROOT/'remote_agent.py'), '--supervise', str(config)],
                                    stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                    start_new_session=True, close_fds=True)
        return {'pid':proc.pid, 'limit_seconds':limit}
    if not run.is_dir(): raise ValueError('run not found')
    if action in ('start','stop'):
        (run/'hosts'/action.upper()).touch()
        return {'marker':action}
    if action == 'finish':
        return write_finish(run, request['stop_round'])
    if action == 'status':
        statuses = list((run/'hosts').glob('*/status.json'))
        return {'worker':json.loads(statuses[0].read_text()) if statuses else {'state':'starting'},
                'supervisor':json.loads((run/'supervisor.json').read_text())}
    if action == 'archive':
        status = json.loads((run/'supervisor.json').read_text())
        if status['state'] not in ('exited','failed'): raise ValueError('supervisor still active')
        archive = run.with_suffix('.zip')
        with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED) as z:
            for p in sorted(run.rglob('*')):
                if p.is_file(): z.write(p, p.relative_to(run).as_posix())
        return {'archive':str(archive), 'bytes':archive.stat().st_size}
    raise ValueError('unknown action')


if __name__ == '__main__':
    p = argparse.ArgumentParser(); p.add_argument('--supervise'); args = p.parse_args()
    if args.supervise: supervise(args.supervise)
    else: print(json.dumps(execute(json.load(sys.stdin))))
