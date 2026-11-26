"""Paired block estimates. Revalidates collected records before calculation."""
import argparse
import json
import math
import random
import statistics
from pathlib import Path
from configuration import sha, REGIONS
from collect import collect, percentile

def paired_interval(values, draws=10000):
    if len(values)<2: raise ValueError('at least two complete blocks')
    rng=random.Random(20261111)
    boot=[statistics.mean(rng.choices(values,k=len(values))) for _ in range(draws)]
    return {'mean':statistics.mean(values),'bootstrap95':[percentile(boot,.025),percentile(boot,.975)],
            'blocks':len(values),'method':'paired-block percentile bootstrap; technical rounds/hosts not resampled'}

def geometric(log_values):
    i=paired_interval(log_values)
    return {'geometric_mean_ratio':math.exp(i['mean']),'bootstrap95':[math.exp(v) for v in i['bootstrap95']],
            'blocks':i['blocks'],'method':'mean of per-block log ratios; '+i['method']}


def campaign_level(runs,blocks):
    """Campaign statistics with the paired block as the replication unit."""
    def arm(key,a):return [runs[(b,a)][key] for b in range(blocks)]
    out={}
    for key,label in (('minimum_host_payloads_per_second','minimum_host_rate_payloads_per_second'),
                      ('median_of_host_median_ms','median_round_latency_ms')):
        lo,hi=arm(key,'low'),arm(key,'paced')
        out[label]={'low':paired_interval(lo),'paced':paired_interval(hi),
                    'difference_paced_minus_low':paired_interval([h-l for h,l in zip(hi,lo)]),
                    'ratio_paced_over_low':geometric([math.log(h/l) for h,l in zip(hi,lo)])}
    lo,hi=arm('view_zero_between_host_median_spread_ms','low'),arm('view_zero_between_host_median_spread_ms','paced')
    if all(v is not None for v in lo+hi):
        out['view_zero_between_host_spread_ms']={'low':paired_interval(lo),'paced':paired_interval(hi),
            'difference_paced_minus_low':paired_interval([h-l for h,l in zip(hi,lo)])}
    else:
        out['view_zero_between_host_spread_ms']={'low_per_block':lo,'paced_per_block':hi,
            'note':'a block lacks view-zero rounds at some host; no interval computed'}
    out['recovery']={}
    for a in ('low','paced'):
        rec=arm('recovery_rounds_total',a); meas=[runs[(b,a)]['hosts'][REGIONS[0]]['rounds'] for b in range(blocks)]
        out['recovery'][a]={'recovery_rounds_per_block':rec,'measured_rounds_per_block':meas,
                            'fraction':sum(rec)/sum(meas),'blocks_with_any_recovery':sum(1 for v in rec if v)}
    out['events_during_measurement']={}
    for a in ('low','paced'):
        total={}
        for b in range(blocks):
            for h in runs[(b,a)]['hosts'].values():
                for k,v in h['events']['during_measurement'].items(): total[k]=total.get(k,0)+v
        out['events_during_measurement'][a]=dict(sorted(total.items()))
    out['scope']=('paired blocks are the replication unit; rounds and hosts are not independent; '
                  'non-overlap of intervals is descriptive, and overlap is not evidence of equivalence')
    return out


def _analyze(root):
    root=Path(root);manifest=json.loads((root/'CAMPAIGN.json').read_text())
    if sha(manifest)!=(root/'CAMPAIGN.sha256').read_text().strip():raise ValueError('campaign pin')
    entries=manifest['runs'];expected={(i,a) for i in range(manifest['blocks']) for a in ('low','paced')}
    actual=[(r['block'],r['arm']) for r in entries]
    if len(actual)!=len(expected) or set(actual)!=expected:raise ValueError('missing or duplicate planned arms')
    runs={};plans={}
    for r in entries:
        folder=root/r['directory']
        if folder.resolve().parent!=root.resolve():raise ValueError('run path escapes campaign')
        plan=json.loads((folder/'plan.json').read_text())
        if sha(plan)!=r['plan_pin']:raise ValueError('changed run plan')
        if json.loads((folder/'source_hashes.json').read_text())!=manifest['source_sha256']:raise ValueError('build changed')
        runs[(r['block'],r['arm'])]=collect(folder);plans[(r['block'],r['arm'])]=plan
    for b in range(manifest['blocks']):
        low=json.loads(json.dumps(plans[(b,'low')]));paced=plans[(b,'paced')]
        if low['genesis']['T']!=1000 or paced['genesis']['T']!=95000:raise ValueError('wrong arm difficulty')
        low['genesis']['T']=95000
        if low!=paced:raise ValueError('unmatched configuration within pair')
    out={'blocks':manifest['blocks'],'hosts':{},'scope':'matched paired blocks; no geographic fairness claim'}
    for region in REGIONS:
        deltas=[];ratios=[];rate_delta=[]
        for b in range(manifest['blocks']):
            lo=runs[(b,'low')]['hosts'][region];hi=runs[(b,'paced')]['hosts'][region]
            deltas.append(hi['median_ms']-lo['median_ms']);ratios.append(hi['median_ms']/lo['median_ms'])
            rate_delta.append(hi['payloads_per_second']-lo['payloads_per_second'])
        out['hosts'][region]={'latency_difference_ms':paired_interval(deltas),'latency_ratio':paired_interval(ratios),
                              'throughput_difference':paired_interval(rate_delta)}
    out['campaign']=campaign_level(runs,manifest['blocks'])
    attempts=root/'ATTEMPTS.jsonl'
    out['replaced_attempts']=[json.loads(l) for l in attempts.read_text().splitlines() if l.strip()] if attempts.exists() else []
    out['run_reports']=[{'block':b,'arm':a,**r} for (b,a),r in runs.items()]
    (root/'PAIRED_RESULTS.json').write_text(json.dumps(out,indent=2));return out

def analyze(root):
    root=Path(root);status=root/'PAIRED_STATUS.json'
    status.write_text(json.dumps({'state':'checking'}))
    try:
        result=_analyze(root)
    except BaseException as exc:
        status.write_text(json.dumps({'state':'failed','error':str(exc)}));raise
    status.write_text(json.dumps({'state':'validated','blocks':result['blocks']}))
    return result

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('root',type=Path);a=p.parse_args();analyze(a.root)
