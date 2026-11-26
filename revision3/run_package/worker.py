"""One voter per process. Start/stop/finish markers belong to this run directory only.

Two plan modes:
  rounds   - fixed warm-up and measured round counts (paired pacing campaign).
  duration - local warm-up by time, then a fixed measurement window that starts at
             the next round start; only rounds finalized and persisted inside the
             window count; the whole window length is the denominator. After its
             cutoff each host keeps voting until a common stop round arrives in
             hosts/FINISH, so slower hosts can still reach quorum.
"""
import argparse
import hashlib
import json
import os
import shutil
import sys
import threading
import time
import traceback
from pathlib import Path
from configuration import N, REGIONS, make_chain, sha, source_hashes
from linked import DurableNode
from stage8v2_workload import make_batch
from authenticated import anchor_for, digest
from router import Router, FUTURE_BYTES_LIMIT
from transport import Transport, atomic_json, QUEUE_LIMIT


def _proc_value(path, key):
    """Linux /proc value in bytes, or None where /proc is unavailable."""
    try:
        for line in Path(path).read_text().splitlines():
            if line.startswith(key+':'):
                return int(line.split()[1])*1024
    except (OSError, ValueError, IndexError):
        return None
    return None


class Telemetry:
    """1 Hz resource and queue samples on the worker's own monotonic clock."""
    def __init__(self, path, folder, transport, router):
        self.path, self.folder, self.transport, self.router = path, folder, transport, router
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.loop, daemon=True)
        self.thread.start()

    def sample(self):
        disk = shutil.disk_usage(self.folder)
        t, r = self.transport, self.router
        return {'time_ns': time.perf_counter_ns(),
                'rss_bytes': _proc_value('/proc/self/status', 'VmRSS'),
                'mem_total_bytes': _proc_value('/proc/meminfo', 'MemTotal'),
                'mem_available_bytes': _proc_value('/proc/meminfo', 'MemAvailable'),
                'disk_free_bytes': disk.free, 'disk_total_bytes': disk.total,
                'incoming_queue': t.incoming.qsize(), 'outgoing_queue_max': max(q.qsize() for q in t.outgoing),
                'queue_limit': QUEUE_LIMIT, 'future_bytes': r.buffer_bytes,
                'future_bytes_limit': FUTURE_BYTES_LIMIT, 'future_rounds': len(r.future)}

    def loop(self):
        with self.path.open('w', encoding='utf-8', buffering=1) as out:
            next_at = time.monotonic()
            while not self.stop.is_set():
                try: out.write(json.dumps(self.sample())+'\n')
                except Exception as exc:  # A missing sample is visible as a coverage gap.
                    out.write(json.dumps({'time_ns': time.perf_counter_ns(), 'error': repr(exc)})+'\n')
                next_at += 1.0
                self.stop.wait(max(0.0, next_at-time.monotonic()))

    def close(self):
        self.stop.set(); self.thread.join(timeout=5)


def read_finish(path):
    if not path.exists(): return None
    value = json.loads(path.read_text())
    if type(value) is not dict or set(value) != {'stop_round'} or type(value['stop_round']) is not int:
        raise ValueError('malformed FINISH marker')
    return value['stop_round']


def run(launch):
    folder = Path(launch['output'])
    folder.mkdir(parents=True, exist_ok=False)
    plan = launch['plan']; index = launch['index']
    if sha(plan) != launch['plan_pin']: raise ValueError('plan pin')
    if type(index) is not int or not 0 <= index < N: raise ValueError('host index')
    if len(launch['hosts']) != N or [h['region'] for h in launch['hosts']] != list(REGIONS):
        raise ValueError('seven ordered hosts required')
    c, keys = make_chain(plan, folder/'chain.jsonl')
    local_keys = {index: keys[index]}
    del keys  # Deterministic research keys are public; this is not key isolation.
    anchor = anchor_for(c.genesis, c.snapshot)
    (folder/'anchor.json').write_bytes(anchor)
    atomic_json(folder/'anchor_pin.json', {'sha256': digest(anchor)})
    atomic_json(folder/'provenance.json', {'plan_pin': launch['plan_pin'], 'index': index,
                'region': REGIONS[index], 'local_ids': [index], 'pid': os.getpid(),
                'python': sys.version, 'source_sha256': source_hashes(), 'n': N, 'f': 2, 'q': 5})
    log = (folder/'events.jsonl').open('w', encoding='utf-8', buffering=1)
    log_lock = threading.Lock()
    def event(kind, **kw):
        with log_lock:
            if not log.closed: log.write(json.dumps({'time_ns': time.perf_counter_ns(), 'kind': kind, **kw})+'\n')
    transport = None; node = None; telemetry = None; timings = []; failed = True
    mode = plan.get('mode', 'rounds'); duration = plan.get('duration')
    total = plan['warmup_rounds'] + plan['measured_rounds']
    try:
        transport = Transport(index, launch['hosts'], {**plan, 'session': launch['plan_pin'],
                              'bind_host': launch.get('bind_host', '0.0.0.0')}, event)
        router = Router(index, transport, event)
        telemetry = Telemetry(folder/'telemetry.jsonl', folder, transport, router)
        atomic_json(folder/'status.json', {'state': 'ready'})
        deadline = time.monotonic()+plan['barrier_seconds']
        while not (folder.parent/'START').exists():
            if (folder.parent/'STOP').exists(): raise RuntimeError('stopped before start')
            if time.monotonic() > deadline: raise TimeoutError('start barrier')
            time.sleep(.02)
        run_started = time.perf_counter_ns(); event('start_observed')
        window_start = window_end = stop_round = None; reported = False; tail_deadline = None

        def more_rounds():
            if mode == 'rounds': return c.round < total
            return stop_round is None or c.round < stop_round

        while more_rounds():
            r = c.round; rd = folder/f'round_{r}'; rd.mkdir()
            started = time.perf_counter_ns()
            if mode == 'duration' and window_start is None and \
                    started >= run_started + duration['warmup_seconds']*10**9:
                window_start = started; window_end = started + duration['window_seconds']*10**9
                event('window_start', round=r)
            if not reported:
                atomic_json(folder/'status.json', {'state': 'running', 'round': r})
            body = b''.join(make_batch(r, plan['batch']))
            generated = time.perf_counter_ns(); y, pi = c.evaluate(); evaluated = time.perf_counter_ns()
            node = DurableNode(c.node(y, pi, body, local_keys), rd/'journal.jsonl')
            ready = time.perf_counter_ns(); leader = node.leader(0)
            node.propose(); view = node.view
            timeout_at = time.monotonic()+plan['timeout_seconds']; fetch_at = 0
            rejected = 0; suppressed = 0
            while node.final is None:
                if (folder.parent/'STOP').exists(): raise RuntimeError('run stopped')
                if (time.perf_counter_ns()-started)/1e9 > plan['round_max_seconds']: raise TimeoutError('round limit')
                if not transport.errors.empty(): raise RuntimeError(transport.errors.get())
                for m in node.take_outbox():
                    k = plan['withhold_every']
                    if k and (r+1) % k == 0 and m['type'] == 'PROPOSAL' and m['payload']['view'] == 0:
                        suppressed += 1; continue
                    destinations = range(N) if m['target'] is None else [m['target']]
                    router.emit(r, m['type'], m['payload'], destinations)
                m = router.next(r)
                if m is not None:
                    # Core receive returns False for expected malformed/stale evidence.
                    # Unexpected exceptions propagate and invalidate this attempt.
                    if not node.receive(m['type'], m['payload']):
                        rejected += 1; event('protocol_rejected', round=r, message_type=m['type'])
                if node.view != view:
                    view = node.view; timeout_at = time.monotonic()+min(plan['timeout_seconds']*2**view, 60)
                if node.final is None and time.monotonic() >= timeout_at:
                    node.timeout(view); timeout_at = float('inf')
                if time.monotonic() >= fetch_at:
                    router.emit(r, 'FETCH', {}, range(N)); fetch_at = time.monotonic()+2
            c.accept(y, pi, node.final); finished = time.perf_counter_ns()
            router.remember_final(r, node.final); router.emit(r, 'FC', node.final, range(N))
            timings.append({'round': r, 'start_ns': started, 'body_generated_ns': generated,
                'vdf_done_ns': evaluated, 'node_ready_ns': ready, 'final_persisted_ns': finished,
                'final_view': node.final['fc']['view'], 'initial_leader': leader,
                'digest': node.final['fc']['digest'], 'body_sha256': hashlib.sha256(body).hexdigest(),
                'count': plan['batch'], 'protocol_rejections': rejected, 'suppressed_proposals': suppressed})
            atomic_json(folder/'timings.json', timings)
            node.close(); node = None
            if mode == 'duration':
                if window_end is not None and finished >= window_end and not reported:
                    reported = True; tail_deadline = time.monotonic()+duration['tail_limit_seconds']
                    event('window_cutoff_passed', round=c.round)
                if reported:
                    atomic_json(folder/'status.json', {'state': 'window_complete', 'round': c.round})
                    if stop_round is None:
                        stop_round = read_finish(folder.parent/'FINISH')
                        if stop_round is not None:
                            event('stop_round_received', stop_round=stop_round, round=c.round)
                            if stop_round < c.round: raise RuntimeError('common stop round already passed')
                        elif time.monotonic() > tail_deadline:
                            raise TimeoutError('no common stop round within tail limit')
        if mode == 'rounds':
            measured = timings[plan['warmup_rounds']:]
            seconds = (measured[-1]['final_persisted_ns']-measured[0]['start_ns'])/1e9
            summary = {'complete': True, 'mode': 'rounds', 'rounds': total, 'measured_rounds': len(measured),
                'unique_payloads': len(measured)*plan['batch'], 'elapsed_seconds': seconds,
                'finalized_payloads_per_second': len(measured)*plan['batch']/seconds, 'head': c.previous.hex()}
        else:
            if window_start is None: raise RuntimeError('measurement window never started')
            inside = [t for t in timings if t['start_ns'] >= window_start and t['final_persisted_ns'] <= window_end]
            summary = {'complete': True, 'mode': 'duration', 'rounds': c.round, 'stop_round': stop_round,
                'run_started_ns': run_started, 'window_start_ns': window_start, 'window_end_ns': window_end,
                'window_seconds': duration['window_seconds'], 'measured_rounds': len(inside),
                'unique_payloads': len(inside)*plan['batch'],
                'finalized_payloads_per_second': len(inside)*plan['batch']/duration['window_seconds'],
                'head': c.previous.hex()}
        atomic_json(folder/'summary.json', summary)
        atomic_json(folder/'status.json', {'state': 'complete', 'round': c.round})
        # Keep serving catch-up certificates until STOP. A missing STOP (for example a
        # lost controller) does not invalidate this host's completed record; after the
        # drain limit the host exits and logs the timeout.
        drain_deadline = time.monotonic()+10*plan['barrier_seconds']
        while not (folder.parent/'STOP').exists():
            router.next(c.round)
            if time.monotonic() > drain_deadline:
                event('stop_barrier_timeout'); break
        else:
            event('stop_observed')
        failed = False
    finally:
        if telemetry: telemetry.close()
        if node: node.close()
        if transport: transport.close()
        c.close()
        with log_lock: log.close()
        atomic_json(folder/'end.json', {'failed': failed})

if __name__ == '__main__':
    p = argparse.ArgumentParser(); p.add_argument('--config', type=Path, required=True)
    a = p.parse_args(); launch = json.loads(a.config.read_text(encoding='utf-8'))
    try: run(launch)
    except BaseException:
        folder = Path(launch['output']); folder.mkdir(parents=True, exist_ok=True)
        (folder/'error.txt').write_text(traceback.format_exc(), encoding='utf-8')
        atomic_json(folder/'status.json', {'state': 'failed'})
        raise
