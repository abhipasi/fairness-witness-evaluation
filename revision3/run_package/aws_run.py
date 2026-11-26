"""SSH coordinator for seven existing Linux hosts. Does not provision AWS resources.

Robustness rules:
  * launch is never retried (it may have succeeded even when SSH failed);
  * start, stop, finish, archive and downloads are idempotent and retried;
  * status polling tolerates unreachable hosts for --status-grace-seconds;
  * an arm interrupted after START can be re-attached by running the same command;
  * a failed arm is never rerun silently: --replace-failed archives it under
    failed_attempts/ and records the replacement in ATTEMPTS.jsonl.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import math
import re
import shlex
import shutil
import subprocess
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from configuration import ROOT, REGIONS, sha, source_hashes, validate_plan
from collect import collect
from paired_analysis import analyze
from prepare_campaign import prepare, prepare_duration, DURATION_PROFILES
import duration_analysis

SSH_OPTIONS = ['-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=15',
               '-o','ServerAliveInterval=15','-o','ServerAliveCountMax=3']
PAIRED = 'FW_PAIRED_CAMPAIGN_V1'; DURATION = 'FW_DURATION_CAMPAIGN_V1'
RUN_NAME = r'(b[0-9]{2}_(low|paced)|d_(b256|b1024|w1024)_r[0-9]{2})'
GIB = 1024**3


def now_utc():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def inventory(path):
    obj = json.loads(Path(path).read_text())
    hosts = obj['hosts']; base = obj['remote_base']
    if not re.fullmatch(r'/[A-Za-z0-9_./-]+', base) or '..' in PurePosixPath(base).parts:
        raise ValueError('remote_base must be a simple absolute POSIX path')
    if base in ('/','/tmp','/home'): raise ValueError('use a dedicated experiment directory')
    if len(hosts) != 7 or [h['region'] for h in hosts] != list(REGIONS):
        raise ValueError('seven hosts in REGIONS order required')
    for h in hosts:
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', h['ssh_alias']): raise ValueError('SSH alias')
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.:-]*', h['host']): raise ValueError('peer endpoint')
        if type(h['port']) is not int or not 1024 <= h['port'] <= 65535: raise ValueError('peer port')
    if len({h['ssh_alias'] for h in hosts}) != 7 or len({h['host'] for h in hosts}) != 7:
        raise ValueError('seven distinct SSH aliases and peer addresses required')
    return obj


def endpoints(inv):
    return [{k:h[k] for k in ('region','host','port')} for h in inv['hosts']]


def command(args, stdin=None, timeout=120):
    result = subprocess.run(args, input=stdin, text=True, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f'{args[0]} failed ({result.returncode}): {result.stderr[-4000:]}')
    return result.stdout


def ssh(host, script, stdin=None, timeout=120):
    return command(['ssh', *SSH_OPTIONS, host['ssh_alias'], script], stdin, timeout)


def rpc(inv, host, action, timeout=600, **kwargs):
    base = inv['remote_base']
    script = shlex.join([base+'/venv/bin/python', base+'/package/remote_agent.py'])
    return json.loads(ssh(host, script, json.dumps({'action':action, **kwargs}), timeout=timeout))


def retry(function, attempts=5, wait=5, sleep=None):
    """Retry an idempotent operation; re-raise the last error."""
    for i in range(attempts):
        try: return function()
        except Exception:
            if i == attempts-1: raise
            (sleep or time.sleep)(wait*(i+1))


def parallel(hosts, function):
    # Wait for every host and retain every error; never abandon background requests.
    with ThreadPoolExecutor(max_workers=7) as pool:
        futures = [pool.submit(function,h) for h in hosts]
        results = []; errors = []
        for h,f in zip(hosts,futures):
            try: results.append(f.result())
            except Exception as exc: results.append(None); errors.append(f"{h['region']}: {exc}")
    if errors: raise RuntimeError('\n'.join(errors))
    return results


def tolerant(hosts, function):
    """Like parallel, but returns None for hosts whose request failed."""
    with ThreadPoolExecutor(max_workers=7) as pool:
        futures = [pool.submit(function,h) for h in hosts]
        out = []
        for f in futures:
            try: out.append(f.result())
            except Exception: out.append(None)
    return out


def deploy(inv, out):
    out = Path(out); out.mkdir(parents=True, exist_ok=False)
    archive = out/'package.zip'
    with zipfile.ZipFile(archive,'w',zipfile.ZIP_DEFLATED) as z:
        for name in source_hashes(): z.write(ROOT/name,name)
    base = inv['remote_base']
    def one(host):
        # mkdir without -p deliberately refuses an existing deployment.
        ssh(host, shlex.join(['mkdir', base]))
        command(['scp',*SSH_OPTIONS,str(archive),host['ssh_alias']+':'+base+'/package.zip'])
        script = ' && '.join([
            shlex.join(['python3','-m','zipfile','-e',base+'/package.zip',base+'/package']),
            shlex.join(['python3','-m','venv',base+'/venv']),
            shlex.join([base+'/venv/bin/python','-m','pip','install','-r',base+'/package/requirements.txt'])])
        ssh(host,script,timeout=900)
        return rpc(inv,host,'preflight')
    try:
        result = parallel(inv['hosts'],one)
        (out/'DEPLOYMENT.json').write_text(json.dumps(result,indent=2))
    except BaseException as exc:
        (out/'FAILED.txt').write_text(str(exc)); raise


def preflight(inv, expected, min_free_gib):
    reports = parallel(inv['hosts'],lambda h:retry(lambda:rpc(inv,h,'preflight',timeout=120),attempts=3))
    if len({r['boot_id'] for r in reports}) != 7: raise ValueError('hosts share a boot ID')
    for h,r in zip(inv['hosts'],reports):
        if r['source_sha256'] != expected: raise ValueError('source mismatch on '+h['region'])
        if r['disk_free_bytes'] < min_free_gib*GIB: raise ValueError('disk headroom on '+h['region'])
    return reports


class ReachError(RuntimeError):
    def __init__(self, message, result):
        super().__init__(message); self.result = result


def reach(inv, seconds=60):
    """All 42 directed peer connections must exchange a token on the real ports."""
    eps = endpoints(inv)
    reports = parallel(inv['hosts'],lambda h:rpc(inv,h,'reach',timeout=seconds+120,index=REGIONS.index(h['region']),
                                                     hosts=eps,seconds=seconds))
    failed = set()
    for i,r in enumerate(reports):
        for j in range(7):
            if j == i: continue
            if str(j) not in r['outbound_seconds']: failed.add((REGIONS[i],REGIONS[j]))   # i could not connect to j
            if j not in r['inbound_from']: failed.add((REGIONS[j],REGIONS[i]))            # i never heard from j
    pairs = sorted(f'{a} -> {b}' for a,b in failed)
    result = {'checked_utc': now_utc(), 'pairs': 42, 'failures': pairs, 'reports': reports}
    if pairs:
        targets = sorted({b for _,b in failed})
        raise ReachError(f'{len(pairs)} of 42 directed peer connections failed:\n  '+'\n  '.join(pairs)+
                         '\nCheck the inbound TCP rule for the peer port on: '+', '.join(targets), result)
    return result


def arm_bytes_estimate(plan):
    """Conservative per-host bytes for one arm: extracted files plus the host-side zip."""
    per_round = 9*plan['batch']*256 + 256*1024
    if plan.get('mode','rounds') == 'rounds':
        rounds = plan['warmup_rounds']+plan['measured_rounds']
    else:
        d = plan['duration']; minimum_round = 1.5 if plan['genesis']['T'] >= 50000 else 0.15
        rounds = math.ceil((d['warmup_seconds']+d['window_seconds']+120)/minimum_round)+d['stop_margin_rounds']
    return int(rounds*per_round*2)


def check_disk(reports, estimate, controller_root, min_free_fraction=0.0, region_names=REGIONS):
    """Each host must keep >=5 GiB (and, for duration runs, >=20% by default) free after the arm."""
    for region,r in zip(region_names,reports):
        after = r['disk_free_bytes']-estimate
        if after < 5*GIB or after < min_free_fraction*r['disk_total_bytes']:
            raise ValueError(f'{region}: free {r["disk_free_bytes"]/GIB:.1f} GiB is too little for an arm '
                             f'estimated at {estimate/GIB:.1f} GiB (keep >=5 GiB and >={min_free_fraction:.0%} free afterwards)')
    local = shutil.disk_usage(controller_root).free
    if local < 7*estimate+2*GIB:
        raise ValueError(f'controller: free {local/GIB:.1f} GiB, need {(7*estimate+2*GIB)/GIB:.1f} GiB for this arm')


def unpack_host(archive, folder, region):
    with zipfile.ZipFile(archive) as z:
        for info in z.infolist():
            path = PurePosixPath(info.filename)
            if (path.is_absolute() or '..' in path.parts or '\\' in info.filename or
                    (info.external_attr >> 16) & 0o170000 == 0o120000):
                raise ValueError('unsafe archive member')
            if path.parts and path.parts[0] == 'hosts':
                if len(path.parts) < 2 or path.parts[1] != region:
                    # START/STOP markers are host-local control files, not evidence.
                    if str(path) in ('hosts/START','hosts/STOP'): continue
                    if str(path) == 'hosts/FINISH':  # common stop round, kept as controller evidence
                        target = folder/'controller_logs'/region/'FINISH'
                        target.parent.mkdir(parents=True,exist_ok=True)
                        with z.open(info) as src, target.open('xb') as dst: shutil.copyfileobj(src,dst)
                        continue
                    raise ValueError('archive contains another host')
                target = folder.joinpath(*path.parts)
            else:
                target = folder/'controller_logs'/region/Path(*path.parts)
            if info.is_dir(): target.mkdir(parents=True,exist_ok=True); continue
            target.parent.mkdir(parents=True,exist_ok=True)
            with z.open(info) as src, target.open('xb') as dst: shutil.copyfileobj(src,dst)


def load_campaign(inv, root):
    root = Path(root).resolve(); manifest = json.loads((root/'CAMPAIGN.json').read_text())
    if sha(manifest) != (root/'CAMPAIGN.sha256').read_text().strip(): raise ValueError('campaign pin')
    if manifest['source_sha256'] != source_hashes(): raise ValueError('local source changed after planning')
    schema = manifest.get('schema')
    if schema == PAIRED:
        expected = [(b,a) for b in range(manifest['blocks']) for a in
                    (('paced','low') if b%2 == 0 else ('low','paced'))]
        if [(r['block'],r['arm']) for r in manifest['runs']] != expected: raise ValueError('campaign order')
    elif schema != DURATION: raise ValueError('unknown campaign schema')
    eps = endpoints(inv)
    # Validate all launch plans before making any remote changes.
    for entry in manifest['runs']:
        name = entry['directory']
        if not re.fullmatch(RUN_NAME,name): raise ValueError('run name')
        folder = root/name; plan = validate_plan(json.loads((folder/'plan.json').read_text()))
        if sha(plan) != entry['plan_pin']: raise ValueError('run pin')
        if schema == PAIRED:
            if plan.get('mode','rounds') != 'rounds': raise ValueError('paired runs use round counts')
            if plan['genesis']['T'] != (1000 if entry['arm']=='low' else 95000): raise ValueError('arm difficulty')
        else:
            batch, withhold = DURATION_PROFILES[entry['profile']]
            if (plan.get('mode') != 'duration' or plan['batch'] != batch or plan['withhold_every'] != withhold
                    or plan['duration'] != manifest['duration'] or plan['genesis']['T'] != manifest['T']):
                raise ValueError('duration plan does not match its profile')
        if json.loads((folder/'source_hashes.json').read_text()) != manifest['source_sha256']:
            raise ValueError('run source changed')
        for i,h in enumerate(inv['hosts']):
            launch = json.loads((folder/f"launch_{h['region']}.json").read_text())
            if (launch['hosts'] != eps or launch['index'] != i or launch['plan'] != plan or
                    launch['plan_pin'] != entry['plan_pin']): raise ValueError('launch mismatch')
    if schema == PAIRED:
        for block in range(manifest['blocks']):
            low=json.loads((root/f'b{block:02d}_low/plan.json').read_text())
            high=json.loads((root/f'b{block:02d}_paced/plan.json').read_text())
            low['genesis']['T']=95000
            if low != high: raise ValueError('unmatched paired plans')
    return root, manifest


def check_pilot_acceptance(path, manifest, inv):
    """A main campaign needs a passing pilot report for the same build, rules and hosts."""
    import pilot_check
    acc = json.loads(Path(path).read_text())
    if acc.get('pass') is not True: raise ValueError('pilot acceptance report does not pass')
    if acc.get('rules_sha256') != sha(pilot_check.RULES): raise ValueError('pilot report used different acceptance rules')
    binding = acc.get('binding') or {}
    if binding.get('source_sha256') != manifest['source_sha256']:
        raise ValueError('pilot report was produced with a different build')
    if binding.get('endpoints') != endpoints(inv):
        raise ValueError('pilot report was produced on different peer endpoints')
    if type(binding.get('hostnames')) is not list or len(binding['hostnames']) != 7:
        raise ValueError('pilot report lacks the seven host identities')
    return acc


PLANNED_FILES = ('plan.json','plan.sha256','source_hashes.json')


def replace_failed_attempt(root, name, attempt):
    """Move a failed attempt aside, unchanged, and restore a clean planned folder."""
    folder = root/name; k = attempt.get('attempt',1)
    target = root/'failed_attempts'/f'{name}_attempt{k}'
    target.parent.mkdir(exist_ok=True)
    if target.exists(): raise ValueError('failed attempt archive already exists: '+str(target))
    folder.rename(target)
    folder.mkdir()
    for f in PLANNED_FILES+tuple(f'launch_{r}.json' for r in REGIONS):
        shutil.copy2(target/f, folder/f)
    with (root/'ATTEMPTS.jsonl').open('a') as log:
        log.write(json.dumps({'run':name,'replaced_attempt':k,'previous_state':attempt.get('state'),
                              'previous_error':attempt.get('error'),'archived_as':str(target.relative_to(root)),
                              'replacement_attempt':k+1,'time_utc':now_utc()})+'\n')
    return k+1


class Arm:
    def __init__(self, inv, root, entry, limit_seconds, status_grace_seconds, poll_seconds=2, sleep=None):
        self.inv, self.root, self.entry = inv, root, entry
        self.name = entry['directory']; self.folder = root/self.name
        self.plan = json.loads((self.folder/'plan.json').read_text())
        self.limit, self.grace, self.poll_seconds = limit_seconds, status_grace_seconds, poll_seconds
        self.sleep = sleep or (lambda s: time.sleep(s))
        self.attempt_file = self.folder/'AWS_ATTEMPT.json'
        self.launched = None  # regions this process launched; None when re-attaching to a started arm

    def record(self, **values):
        current = json.loads(self.attempt_file.read_text()) if self.attempt_file.exists() else {}
        current.update(values); current['updated_utc'] = now_utc()
        self.attempt_file.write_text(json.dumps(current,indent=2))
        return current

    def statuses(self, remote):
        return tolerant(self.inv['hosts'],lambda h:rpc(self.inv,h,'status',timeout=60,run=remote))

    def wait(self, remote, done, seconds):
        deadline = time.monotonic()+seconds; last_complete = time.monotonic()
        while True:
            statuses = self.statuses(remote)
            known = [s for s in statuses if s is not None]
            bad = [f"{h['region']} (worker {s['worker']['state']}, supervisor {s['supervisor']['state']}"
                   f"{': '+s['supervisor']['error'] if s['supervisor'].get('error') else ''})"
                   for h,s in zip(self.inv['hosts'],statuses)
                   if s is not None and (s['supervisor']['state']=='failed' or s['worker']['state']=='failed')]
            if bad:
                (self.folder/'LAST_STATUSES.json').write_text(json.dumps(statuses,indent=2))
                raise RuntimeError('remote worker failed on '+'; '.join(bad))
            if len(known) == 7:
                last_complete = time.monotonic()
                if all(done(s) for s in statuses): return statuses
            elif time.monotonic()-last_complete > self.grace:
                lost = [h['region'] for h,s in zip(self.inv['hosts'],statuses) if s is None]
                raise RuntimeError(f'status unavailable for {self.grace} s from: '+', '.join(lost))
            if time.monotonic() >= deadline: raise TimeoutError('waiting for remote state')
            self.sleep(self.poll_seconds if len(known) == 7 else 5)

    def wait_quiet(self, remote, seconds=120):
        """Wait until no supervisor of a stopped attempt is still running (best effort)."""
        deadline = time.monotonic()+seconds
        while time.monotonic() < deadline:
            statuses = self.statuses(remote)
            if all(s is None or s['supervisor']['state'] in ('exited','failed') for s in statuses): return
            self.sleep(5)
        raise RuntimeError('previous attempt still running on some host; stop it before replacing')

    def preserve_failed(self, remote, attempt_number):
        """Copy every reachable host's raw files of a failed attempt before anything else happens."""
        out = self.folder/f'failed_remote_archives_attempt{attempt_number}'
        try:
            try: self.wait_quiet(remote, 180)
            except Exception as exc: print(f'warning: {exc}', flush=True)
            if out.exists(): return
            # Copy only hosts this attempt launched: a host whose launch failed may hold another
            # campaign's directory of the same name.
            if self.launched is not None and not self.launched:
                self.record(failed_evidence='none: the attempt failed before launching on any host'); return
            result = fetch_archives(self.inv, remote, out, self.launched)
            (out/'REMOTE_ARCHIVES.json').write_text(json.dumps(result, indent=2))
            copied = sum(1 for v in result['hosts'].values() if v == 'copied')
            self.record(failed_evidence=out.name, failed_evidence_hosts_copied=copied,
                        failed_evidence_missing=[r for r, v in result['hosts'].items() if v != 'copied'])
        except Exception as exc:  # never mask the original failure
            self.record(failed_evidence_error=str(exc))

    def broadcast(self, remote, action, **kw):
        return parallel(self.inv['hosts'],lambda h:retry(lambda:rpc(self.inv,h,action,timeout=120,run=remote,**kw),sleep=self.sleep))

    def stop_all(self, remote):
        errors = []
        for h in self.inv['hosts']:
            try: retry(lambda:rpc(self.inv,h,'stop',timeout=60,run=remote),attempts=3,sleep=self.sleep)
            except Exception as exc: errors.append(f"{h['region']}: {exc}")
        return errors

    def execute(self, attempt_number=1, resume=None):
        remote = self.name if attempt_number == 1 else f'{self.name}_a{attempt_number}'
        stage = (resume or {}).get('state')
        try:
            if stage is None:
                self.launched = []
                self.record(state='launching', attempt=attempt_number, remote_run=remote,
                            limit_seconds=self.limit, started_utc=now_utc())
                (self.folder/'ENVIRONMENT.json').write_text(json.dumps({'kind':'remote_seven_host',
                    'scope':'distinct Linux boot IDs; geographic placement requires AWS inventory evidence',
                    'hosts':self.inv['hosts']},indent=2))
                for h in self.inv['hosts']:  # launch is never retried
                    launch = json.loads((self.folder/f"launch_{h['region']}.json").read_text())
                    launch['min_free_bytes'] = GIB
                    rpc(self.inv,h,'launch',run=remote,launch=launch,limit_seconds=self.limit)
                    self.launched.append(h['region'])
                self.record(state='launched')
                self.wait(remote,lambda s:s['worker']['state']=='ready',150)
                self.broadcast(remote,'start')
                self.record(state='started')
                stage = 'started'
            if self.plan.get('mode') == 'duration' and stage in ('started','finishing'):
                stop_round = (resume or {}).get('stop_round')
                if stop_round is None:
                    statuses = self.wait(remote,lambda s:s['worker']['state'] in ('window_complete','complete'),self.limit)
                    rounds = [s['worker'].get('round') for s in statuses]
                    if any(type(r) is not int for r in rounds): raise RuntimeError('status without round index')
                    stop_round = max(rounds)+self.plan['duration']['stop_margin_rounds']
                    self.record(state='finishing', stop_round=stop_round, rounds_at_cutoff=rounds)
                self.broadcast(remote,'finish',stop_round=stop_round)
                stage = 'started'
            if stage in ('started','stopping'):
                self.wait(remote,lambda s:s['worker']['state']=='complete',self.limit)
                self.broadcast(remote,'stop')
                self.record(state='stopping')
                self.wait(remote,lambda s:s['supervisor']['state']=='exited',120)
        except BaseException as exc:
            cleanup = self.stop_all(remote)
            self.record(state='failed',error=str(exc),cleanup_errors=cleanup)
            self.preserve_failed(remote, attempt_number)
            raise
        try:
            self.record(state='collecting')
            for h in self.inv['hosts']:
                archive = self.folder/(h['region']+'.zip')
                if archive.exists(): archive.unlink()
                for target in (self.folder/'hosts'/h['region'], self.folder/'controller_logs'/h['region']):
                    if target.exists(): shutil.rmtree(target)  # partial download from an interrupted collection
                result = retry(lambda:rpc(self.inv,h,'archive',timeout=900,run=remote),sleep=self.sleep)
                retry(lambda:command(['scp',*SSH_OPTIONS,h['ssh_alias']+':'+result['archive'],str(archive)],timeout=1800),
                      sleep=self.sleep)
                unpack_host(archive,self.folder,h['region'])
            collect(self.folder)
            self.record(state='validated',finished_utc=now_utc())
            collect(self.folder)  # Refresh evidence hashes after final attempt state.
        except BaseException as exc:
            self.record(state='collection_failed',error=str(exc))
            self.preserve_failed(remote, attempt_number)
            raise


def run_campaign(inv, root, limit_seconds=7200, min_free_gib=20, max_runs=None, budget_hours=24,
                 replace_failed=False, skip_reach=False, status_grace_seconds=600, reach_seconds=60,
                 duration_min_free_fraction=0.20, continue_after_failure=False, pilot=False,
                 pilot_acceptance=None):
    if type(limit_seconds) is not int or not 60 <= limit_seconds <= 86400: raise ValueError('wall limit 60..86400')
    if type(min_free_gib) is not int or min_free_gib < 1: raise ValueError('positive disk headroom')
    if max_runs is not None and (type(max_runs) is not int or max_runs < 1): raise ValueError('positive max runs')
    if not 0 < budget_hours <= 48: raise ValueError('controller budget must be 0..48 hours')
    if not 30 <= status_grace_seconds <= 3600: raise ValueError('status grace 30..3600 s')
    controller_deadline=time.monotonic()+budget_hours*3600
    root, manifest = load_campaign(inv, root)
    if continue_after_failure and manifest['schema'] != DURATION:
        raise ValueError('--continue-after-failure applies to duration campaigns only (paired blocks need both arms)')
    if continue_after_failure and replace_failed:
        raise ValueError('choose either --continue-after-failure or --replace-failed')
    if pilot and pilot_acceptance: raise ValueError('a pilot campaign does not take a pilot acceptance report')
    if not pilot and not pilot_acceptance:
        raise ValueError('main campaigns require --pilot-acceptance PILOT_ACCEPTANCE.json (or --pilot for the pilot itself)')
    marker = root/'CAMPAIGN_ROLE.json'
    role = {'role':'pilot' if pilot else 'main'}
    if marker.exists() and json.loads(marker.read_text()) != role:
        raise ValueError(f'campaign was started as {json.loads(marker.read_text())["role"]}; it cannot change role')
    acceptance = None if pilot else check_pilot_acceptance(pilot_acceptance, manifest, inv)
    marker.write_text(json.dumps(role))
    state = root/'AWS_STATUS.json'
    state.write_text(json.dumps({'state':'preflight',**role}))
    try:
        reports = preflight(inv,manifest['source_sha256'],min_free_gib)
        (root/'AWS_PREFLIGHT.json').write_text(json.dumps(reports,indent=2))
        if acceptance is not None:
            if [r['hostname'] for r in reports] != acceptance['binding']['hostnames']:
                raise ValueError('pilot acceptance was obtained on different machines (hostnames differ)')
            copy = root/'PILOT_ACCEPTANCE.json'
            if not copy.exists(): copy.write_bytes(Path(pilot_acceptance).read_bytes())
            elif copy.read_bytes() != Path(pilot_acceptance).read_bytes():
                raise ValueError('a different pilot acceptance report is already bound to this campaign')
        executed = 0
        for entry in manifest['runs']:
            name = entry['directory']; folder = root/name
            arm = Arm(inv,root,entry,limit_seconds,status_grace_seconds)
            attempt = json.loads(arm.attempt_file.read_text()) if arm.attempt_file.exists() else None
            if attempt and attempt['state'] == 'validated':
                collect(folder); continue
            resumable = bool(attempt) and attempt['state'] in ('started','finishing','stopping','collecting')
            if max_runs is not None and executed >= max_runs and not resumable: break
            if attempt and not resumable and continue_after_failure:
                print(f'{name}: retained failed attempt {attempt.get("attempt",1)} ({attempt["state"]}); not rerun',flush=True)
                continue
            if attempt and not resumable:
                if not replace_failed:
                    raise ValueError(f'{name}: attempt {attempt.get("attempt",1)} is {attempt["state"]} '
                                     f'({attempt.get("error","no error recorded")}). Inspect it, then rerun with '
                                     '--replace-failed to archive it and start a labelled new attempt.')
                old_remote = attempt.get('remote_run', name)
                arm.stop_all(old_remote)  # make sure nothing of the old attempt still holds the ports
                arm.wait_quiet(old_remote)
                number = replace_failed_attempt(root,name,attempt)
                kept = root/'failed_attempts'/f'{name}_attempt{number-1}'
                raw = kept/f'failed_remote_archives_attempt{number-1}'
                if not raw.exists():  # attempts that failed before automatic preservation existed
                    result = fetch_archives(inv,old_remote,raw)
                    (raw/'REMOTE_ARCHIVES.json').write_text(json.dumps(result,indent=2))
                arm = Arm(inv,root,entry,limit_seconds,status_grace_seconds); attempt = None
            else:
                number = attempt.get('attempt',1) if attempt else 1
            if not resumable:
                remote_name = name if number == 1 else f'{name}_a{number}'
                clash = [h['region'] for h,r in zip(inv['hosts'],parallel(inv['hosts'],lambda h:retry(
                    lambda:rpc(inv,h,'exists',timeout=60,run=remote_name),attempts=3))) if r['exists']]
                if clash:
                    raise ValueError(f'remote run directory {remote_name} already exists on {", ".join(clash)}: this '
                                     'deployment was used by another campaign; deploy to a fresh remote_base')
                if time.monotonic()+limit_seconds > controller_deadline:
                    raise TimeoutError('controller time budget; no new arm launched')
                reports=preflight(inv,manifest['source_sha256'],min_free_gib)
                check_disk(reports,arm_bytes_estimate(arm.plan),root,
                           duration_min_free_fraction if arm.plan.get('mode')=='duration' else 0.0)
                (folder/'AWS_PREFLIGHT.json').write_text(json.dumps(reports,indent=2))
                if not skip_reach and executed == 0:
                    (root/f'REACH_{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}.json').write_text(
                        json.dumps(reach(inv,reach_seconds),indent=2))
            else:
                print(f'Re-attaching to {name} (state {attempt["state"]})',flush=True)
            try:
                if resumable and attempt['state'] == 'collecting':
                    arm.execute(number, resume={'state':'done'})
                else:
                    arm.execute(number, resume=attempt if resumable else None)
            except Exception as exc:
                if not continue_after_failure: raise
                print(f'{name}: FAILED and retained ({exc}); raw host files preserved; continuing with the next planned run',flush=True)
                executed += 1
                continue
            executed += 1
            print('Validated '+name,flush=True)
        states = [json.loads((root/r['directory']/'AWS_ATTEMPT.json').read_text())['state']
                  if (root/r['directory']/'AWS_ATTEMPT.json').exists() else 'not run' for r in manifest['runs']]
        complete = all(s == 'validated' for s in states)
        finished_with_failures = (continue_after_failure and not complete and
                                  all(s not in ('not run','started','finishing','stopping','collecting') for s in states))
        if complete or finished_with_failures:
            if manifest['schema'] == PAIRED: analyze(root)
            else: duration_analysis.analyze_campaign(root)
        state.write_text(json.dumps({'state':'validated' if complete else
                                     'complete_with_retained_failures' if finished_with_failures else 'partial',
                                     'new_runs':executed,'run_states':states,**role}))
    except BaseException as exc:
        state.write_text(json.dumps({'state':'failed','error':str(exc)})); raise


def fetch_archives(inv, remote, out, regions=None):
    """Best-effort copy of each host's raw files for a failed attempt (never accepted as evidence)."""
    out = Path(out); out.mkdir(parents=True, exist_ok=False); result = {'remote_run': remote, 'accepted': False, 'hosts': {}}
    for h in inv['hosts']:
        if regions is not None and h['region'] not in regions:
            result['hosts'][h['region']] = 'not copied: this attempt never launched on this host'; continue
        try:
            info = retry(lambda:rpc(inv,h,'archive',timeout=900,run=remote),attempts=3)
            command(['scp',*SSH_OPTIONS,h['ssh_alias']+':'+info['archive'],str(out/(h['region']+'.zip'))],timeout=1800)
            result['hosts'][h['region']] = 'copied'
        except Exception as exc:
            result['hosts'][h['region']] = 'not copied: '+str(exc)[-300:]
    return result


def recover(inv, run, out):
    """Copy a stopped attempt without accepting it as scientific evidence."""
    if not re.fullmatch(RUN_NAME+r'(_a[0-9]+)?',run): raise ValueError('run name')
    out=Path(out); out.mkdir(parents=True,exist_ok=False); failures=[]
    for h in inv['hosts']:
        try:
            result=rpc(inv,h,'archive',run=run)
            command(['scp',*SSH_OPTIONS,h['ssh_alias']+':'+result['archive'],str(out/(h['region']+'.zip'))],timeout=1800)
        except Exception as exc: failures.append({'region':h['region'],'error':str(exc)})
    (out/'RECOVERY.json').write_text(json.dumps({'run':run,'accepted':False,'errors':failures},indent=2))
    if failures: raise RuntimeError('some hosts could not be recovered; see RECOVERY.json')


def main(argv=None):
    p=argparse.ArgumentParser(); p.add_argument('--inventory',required=True,type=Path)
    sub=p.add_subparsers(dest='action',required=True)
    prep=sub.add_parser('prepare',help='paired paced/low campaign');prep.add_argument('--campaign',type=Path,required=True)
    prep.add_argument('--seed-hex',required=True);prep.add_argument('--blocks',type=int,default=20)
    prep.add_argument('--batch',type=int,default=1024);prep.add_argument('--measured',type=int,default=250)
    prep.add_argument('--warmup',type=int,default=20)
    pd=sub.add_parser('prepare-duration',help='fixed-duration campaign (default: five W1024 runs)')
    pd.add_argument('--campaign',type=Path,required=True); pd.add_argument('--seed-hex',required=True)
    pd.add_argument('--profiles',nargs='+',default=['W1024']); pd.add_argument('--repetitions',type=int,default=5)
    pd.add_argument('--warmup-seconds',type=int,default=300); pd.add_argument('--window-seconds',type=int,default=1800)
    pd.add_argument('--stop-margin-rounds',type=int,default=40); pd.add_argument('--tail-limit-seconds',type=int,default=1800)
    d=sub.add_parser('deploy'); d.add_argument('--out',required=True,type=Path)
    f=sub.add_parser('preflight'); f.add_argument('--out',required=True,type=Path); f.add_argument('--min-free-gib',type=int,default=20)
    rc=sub.add_parser('reach',help='check all 42 directed peer connections'); rc.add_argument('--out',required=True,type=Path)
    rc.add_argument('--seconds',type=int,default=60)
    r=sub.add_parser('run'); r.add_argument('--campaign',required=True,type=Path)
    r.add_argument('--limit-seconds',type=int,default=7200); r.add_argument('--min-free-gib',type=int,default=20)
    r.add_argument('--max-runs',type=int)
    r.add_argument('--budget-hours',type=float,default=24)
    r.add_argument('--replace-failed',action='store_true',help='archive failed attempts and start labelled new ones')
    r.add_argument('--pilot',action='store_true',help='this campaign IS the pilot (not evidence)')
    r.add_argument('--pilot-acceptance',type=Path,help='passing PILOT_ACCEPTANCE.json required for main campaigns')
    r.add_argument('--continue-after-failure',action='store_true',
                   help='duration campaigns: keep a failed run as a failure and go on to the next planned run')
    r.add_argument('--skip-reach',action='store_true'); r.add_argument('--status-grace-seconds',type=int,default=600)
    r.add_argument('--duration-min-free-fraction',type=float,default=0.20,
                   help='pre-launch disk headroom for duration arms (stability rule uses 20%%)')
    c=sub.add_parser('recover'); c.add_argument('--run',required=True); c.add_argument('--out',type=Path,required=True)
    a=p.parse_args(argv); inv=inventory(a.inventory)
    if a.action=='prepare':
        prepare(a.campaign,endpoints(inv),bytes.fromhex(a.seed_hex),a.blocks,a.batch,a.measured,a.warmup,inv['remote_base']+'/runs')
    elif a.action=='prepare-duration':
        prepare_duration(a.campaign,endpoints(inv),bytes.fromhex(a.seed_hex),tuple(a.profiles),a.repetitions,95000,
                         a.warmup_seconds,a.window_seconds,a.stop_margin_rounds,a.tail_limit_seconds,inv['remote_base']+'/runs')
    elif a.action=='deploy': deploy(inv,a.out)
    elif a.action=='preflight':
        result=preflight(inv,source_hashes(),a.min_free_gib)
        with a.out.open('x') as out: json.dump(result,out,indent=2)
    elif a.action=='reach':
        try: result=reach(inv,a.seconds)
        except ReachError as exc:
            with a.out.open('x') as out: json.dump(exc.result,out,indent=2)
            raise SystemExit('REACH FAILED: '+str(exc))
        with a.out.open('x') as out: json.dump(result,out,indent=2)
        print('All 42 directed peer connections succeeded.')
    elif a.action=='recover': recover(inv,a.run,a.out)
    else: run_campaign(inv,a.campaign,a.limit_seconds,a.min_free_gib,a.max_runs,a.budget_hours,
                       a.replace_failed,a.skip_reach,a.status_grace_seconds,
                       duration_min_free_fraction=a.duration_min_free_fraction,
                       continue_after_failure=a.continue_after_failure,
                       pilot=a.pilot,pilot_acceptance=a.pilot_acceptance)


if __name__ == '__main__':
    main()
