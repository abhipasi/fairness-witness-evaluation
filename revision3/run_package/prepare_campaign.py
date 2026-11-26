"""Prepare an immutable paired plan. Does not contact or provision any server."""
import argparse
import hashlib
import json
from pathlib import Path
from configuration import REGIONS, make_plan, sha, source_hashes

def prepare(out, hosts, master_seed, blocks=20, batch=1024, measured=250, warmup=20, remote_root='/tmp/fw-revision2'):
    if type(blocks) is not int or not 2 <= blocks <= 100: raise ValueError('blocks 2..100')
    if len(master_seed) != 32: raise ValueError('32-byte seed')
    if len(hosts) != 7 or [h['region'] for h in hosts] != list(REGIONS): raise ValueError('ordered seven-host endpoints')
    if len({(h['host'],h['port']) for h in hosts}) != 7: raise ValueError('duplicate endpoint')
    for h in hosts:
        if not isinstance(h['host'],str) or type(h['port']) is not int or not 1 <= h['port'] <= 65535: raise ValueError('endpoint')
    out = Path(out); out.mkdir(parents=True,exist_ok=False)
    frozen = source_hashes(); runs=[]
    for block in range(blocks):
        seed = hashlib.sha256(b'FW_PAIR_SEED_V1'+master_seed+block.to_bytes(4,'big')).digest()
        order = [('paced',95000),('low',1000)] if block%2 == 0 else [('low',1000),('paced',95000)]
        for arm,T in order:
            run_id=f'b{block:02d}_{arm}'; folder=out/run_id;folder.mkdir()
            plan=make_plan(f'PAIR_{block:02d}',seed,T,batch,warmup,measured,timeout=20.)
            (folder/'plan.json').write_text(json.dumps(plan,indent=2));(folder/'plan.sha256').write_text(sha(plan))
            (folder/'source_hashes.json').write_text(json.dumps(frozen,indent=2))
            for i,region in enumerate(REGIONS):
                launch={'index':i,'hosts':hosts,'plan':plan,'plan_pin':sha(plan),
                        'output':f'{remote_root}/{run_id}/hosts/{region}'}
                (folder/f'launch_{region}.json').write_text(json.dumps(launch,indent=2))
            runs.append({'block':block,'arm':arm,'directory':run_id,'plan_pin':sha(plan)})
    manifest={'schema':'FW_PAIRED_CAMPAIGN_V1','master_seed_hex':master_seed.hex(),'blocks':blocks,'runs':runs,
              'source_sha256':frozen,'status':'prepared only; launch/collection not performed'}
    (out/'CAMPAIGN.json').write_text(json.dumps(manifest,indent=2));(out/'CAMPAIGN.sha256').write_text(sha(manifest))
    return manifest

# Fixed-duration profiles. W1024 suppresses outgoing view-zero proposals at global
# round indices 9, 19, 29, ... (withhold_every=10), including warm-up rounds, as in
# the historical duration campaign. Seven voters here; the historical runs used n=48.
DURATION_PROFILES = {'B256': (256, 0), 'B1024': (1024, 0), 'W1024': (1024, 10)}


def prepare_duration(out, hosts, master_seed, profiles=('W1024',), repetitions=5, T=95000,
                     warmup_seconds=300, window_seconds=1800, stop_margin_rounds=40,
                     tail_limit_seconds=1800, remote_root='/tmp/fw-revision2'):
    if type(repetitions) is not int or not 1 <= repetitions <= 20: raise ValueError('repetitions 1..20')
    if len(master_seed) != 32: raise ValueError('32-byte seed')
    if not profiles or any(p not in DURATION_PROFILES for p in profiles) or len(set(profiles)) != len(profiles):
        raise ValueError('profiles must be distinct names from '+', '.join(DURATION_PROFILES))
    if len(hosts) != 7 or [h['region'] for h in hosts] != list(REGIONS): raise ValueError('ordered seven-host endpoints')
    if len({(h['host'],h['port']) for h in hosts}) != 7: raise ValueError('duplicate endpoint')
    duration = {'warmup_seconds': warmup_seconds, 'window_seconds': window_seconds,
                'stop_margin_rounds': stop_margin_rounds, 'tail_limit_seconds': tail_limit_seconds}
    out = Path(out); out.mkdir(parents=True, exist_ok=False)
    frozen = source_hashes(); runs = []
    for profile in profiles:
        batch, withhold = DURATION_PROFILES[profile]
        for rep in range(1, repetitions+1):
            seed = hashlib.sha256(b'FW_DURATION_SEED_V1'+master_seed+profile.encode()+rep.to_bytes(4,'big')).digest()
            run_id = f'd_{profile.lower()}_r{rep:02d}'; folder = out/run_id; folder.mkdir()
            plan = make_plan(f'DURATION_{profile}_{rep:02d}', seed, T, batch, 0, 0, timeout=20.,
                             withhold_every=withhold, duration=duration)
            (folder/'plan.json').write_text(json.dumps(plan,indent=2)); (folder/'plan.sha256').write_text(sha(plan))
            (folder/'source_hashes.json').write_text(json.dumps(frozen,indent=2))
            for i,region in enumerate(REGIONS):
                launch={'index':i,'hosts':hosts,'plan':plan,'plan_pin':sha(plan),
                        'output':f'{remote_root}/{run_id}/hosts/{region}'}
                (folder/f'launch_{region}.json').write_text(json.dumps(launch,indent=2))
            runs.append({'profile':profile,'repetition':rep,'directory':run_id,'plan_pin':sha(plan)})
    manifest = {'schema':'FW_DURATION_CAMPAIGN_V1','master_seed_hex':master_seed.hex(),'T':T,
                'profiles':list(profiles),'repetitions':repetitions,'duration':duration,'runs':runs,
                'source_sha256':frozen,
                'scope':'new seven-voter fixed-duration runs; not replacements inside the historical n=48 aggregate',
                'status':'prepared only; launch/collection not performed'}
    (out/'CAMPAIGN.json').write_text(json.dumps(manifest,indent=2)); (out/'CAMPAIGN.sha256').write_text(sha(manifest))
    return manifest


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);p.add_argument('--hosts',type=Path,required=True)
    p.add_argument('--seed-hex',required=True);p.add_argument('--blocks',type=int,default=20);p.add_argument('--batch',type=int,default=1024)
    p.add_argument('--measured',type=int,default=250);p.add_argument('--warmup',type=int,default=20)
    p.add_argument('--remote-root',default='/tmp/fw-revision2')
    a=p.parse_args();prepare(a.out,json.loads(a.hosts.read_text()),bytes.fromhex(a.seed_hex),a.blocks,a.batch,a.measured,a.warmup,a.remote_root)
