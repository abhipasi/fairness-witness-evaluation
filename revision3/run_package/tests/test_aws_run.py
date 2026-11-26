import copy
import json
import zipfile
from pathlib import Path
import pytest
import aws_run as aws
import remote_agent as agent
from configuration import REGIONS, sha, source_hashes
from prepare_campaign import prepare, prepare_duration


def example():
    return {'remote_base':'/home/ubuntu/fw_test', 'hosts':[
        {'region':r,'host':f'192.0.2.{i+1}','port':41000,'ssh_alias':f'fw-{r}'}
        for i,r in enumerate(REGIONS)]}


@pytest.mark.parametrize('attack',['alias','path','duplicate','order','port'])
def test_inventory_rejects_unsafe_or_ambiguous_hosts(tmp_path,attack):
    inv=example()
    if attack=='alias': inv['hosts'][0]['ssh_alias']='-oProxyCommand=evil'
    elif attack=='path': inv['remote_base']='/home/ubuntu/../etc'
    elif attack=='duplicate': inv['hosts'][1]['host']=inv['hosts'][0]['host']
    elif attack=='order': inv['hosts'].reverse()
    else: inv['hosts'][0]['port']=True
    path=tmp_path/'inventory.json';path.write_text(json.dumps(inv))
    with pytest.raises(ValueError): aws.inventory(path)


@pytest.mark.parametrize('member',['../outside','/absolute','hosts/mumbai/file','hosts/virginia1/../../escape','..\\escape'])
def test_archive_rejects_escape_and_foreign_host(tmp_path,member):
    path=tmp_path/'bad.zip'
    with zipfile.ZipFile(path,'w') as z:z.writestr(member,'data')
    with pytest.raises(ValueError):aws.unpack_host(path,tmp_path/'result','virginia1')


def test_archive_preserves_host_and_supervisor_logs(tmp_path):
    path=tmp_path/'good.zip'
    with zipfile.ZipFile(path,'w') as z:
        z.writestr('hosts/virginia1/end.json','{}');z.writestr('hosts/START','')
        z.writestr('resources.jsonl','sample')
    aws.unpack_host(path,tmp_path/'result','virginia1')
    assert (tmp_path/'result/hosts/virginia1/end.json').read_text()=='{}'
    assert (tmp_path/'result/controller_logs/virginia1/resources.jsonl').read_text()=='sample'
    with pytest.raises(FileExistsError):aws.unpack_host(path,tmp_path/'result','virginia1')


@pytest.mark.parametrize('attack',['same_machine','build','disk'])
def test_preflight_rejects_invalid_deployment(monkeypatch,attack):
    inv=example(); sources={'test':'hash'}
    def rpc(inv,h,action,**kw):
        return {'boot_id':'same' if attack=='same_machine' else h['region'],
                'source_sha256':{} if attack=='build' else sources,
                'disk_free_bytes':0 if attack=='disk' else 100*1024**3}
    monkeypatch.setattr(aws,'rpc',rpc)
    with pytest.raises(ValueError):aws.preflight(inv,sources,20)


def campaign(tmp_path):
    inv=example();root=tmp_path/'campaign'
    endpoints=[{k:h[k] for k in ('region','host','port')} for h in inv['hosts']]
    prepare(root,endpoints,bytes(32),blocks=2,batch=2,measured=1,warmup=0)
    return inv,root


def test_changed_launch_fails_before_any_remote_call(tmp_path,monkeypatch):
    inv,root=campaign(tmp_path)
    path=root/'b00_paced/launch_virginia1.json';obj=json.loads(path.read_text());obj['index']=2
    path.write_text(json.dumps(obj))
    monkeypatch.setattr(aws,'rpc',lambda *a,**k:pytest.fail('remote call before validation'))
    with pytest.raises(ValueError,match='launch mismatch'):aws.run_campaign(inv,root,pilot=True)


def fake_remote(monkeypatch, tmp_path, fail=False, flaky=None, launch_error=None, start_error=None):
    """Simulated hosts. flaky={'tokyo': n} makes the first n status calls for Tokyo fail."""
    states={};calls=[];flaky=dict(flaky or {});finish=[];rounds={}
    def rpc(inv,h,action,timeout=600,**kw):
        calls.append((h['region'],action,kw.get('run')));key=(h['region'],kw.get('run'))
        if action=='preflight':return {'boot_id':h['region'],'source_sha256':source_hashes(),'hostname':'ip-'+h['region'],
                                       'disk_free_bytes':100*1024**3,'disk_total_bytes':200*1024**3}
        if action=='reach':return {'outbound_seconds':{str(j):0.1 for j in range(7) if j!=kw['index']},
                                   'inbound_from':[j for j in range(7) if j!=kw['index']]}
        if action=='launch':
            if launch_error and h['region']==launch_error:raise RuntimeError('ssh lost during launch')
            states[key]='ready';return {'pid':1}
        if action=='start':
            if start_error and start_error.get(h['region'],0)>0:
                start_error[h['region']]-=1;raise RuntimeError('transient ssh failure')
            states[key]='failed' if fail and h['region']=='tokyo' else 'complete';return {}
        if action=='finish':finish.append((h['region'],kw['stop_round']));return {}
        if action=='stop':states[key]='exited';return {}
        if action=='status':
            if flaky.get(h['region'],0)>0:flaky[h['region']]-=1;raise RuntimeError('ssh timeout')
            st=states.get(key,'exited')
            return {'worker':{'state':'complete' if st=='exited' else st,'round':rounds.get(key,3)},
                    'supervisor':{'state':'exited' if st=='exited' else 'starting'}}
        if action=='archive':return {'archive':'/test/'+h['region']+'.zip'}
        if action=='exists':return {'exists':key in states}
        raise AssertionError(action)
    monkeypatch.setattr(aws,'rpc',rpc)
    def command(args,**kw):
        with zipfile.ZipFile(args[-1],'w') as z:z.writestr('worker.log','synthetic')
        return ''
    monkeypatch.setattr(aws,'command',command)
    monkeypatch.setattr(aws,'collect',lambda root:{'validated':True})
    monkeypatch.setattr(aws.time,'sleep',lambda s:None)
    return calls,states,finish,rounds


def launches(calls): return [c for c in calls if c[1]=='launch']


def test_order_partial_resume_and_complete_analysis(tmp_path,monkeypatch):
    inv,root=campaign(tmp_path);calls,_,_,_=fake_remote(monkeypatch,tmp_path)
    analyses=[];monkeypatch.setattr(aws,'analyze',lambda p:analyses.append(p))
    aws.run_campaign(inv,root,pilot=True,max_runs=1)
    assert json.loads((root/'AWS_STATUS.json').read_text())['state']=='partial'
    assert not analyses
    assert len([c for c in calls if c[1]=='reach'])==7
    aws.run_campaign(inv,root,pilot=True)
    assert len(launches(calls))==28
    assert len(analyses)==1
    assert json.loads((root/'AWS_STATUS.json').read_text())['state']=='validated'


def test_worker_failure_stops_every_host_and_refuses_resume(tmp_path,monkeypatch):
    inv,root=campaign(tmp_path);calls,_,_,_=fake_remote(monkeypatch,tmp_path,fail=True)
    with pytest.raises(RuntimeError,match='worker failed on tokyo'):aws.run_campaign(inv,root,pilot=True)
    assert len([c for c in calls if c[1]=='stop'])==7
    assert json.loads((root/'b00_paced/AWS_ATTEMPT.json').read_text())['state']=='failed'
    before=len(launches(calls))
    with pytest.raises(ValueError,match='--replace-failed'):aws.run_campaign(inv,root,pilot=True)
    assert len(launches(calls))==before


def test_transient_status_failures_are_tolerated(tmp_path,monkeypatch):
    inv,root=campaign(tmp_path);calls,_,_,_=fake_remote(monkeypatch,tmp_path,flaky={'tokyo':3,'sydney':2})
    monkeypatch.setattr(aws,'analyze',lambda p:None)
    aws.run_campaign(inv,root,pilot=True)
    assert json.loads((root/'AWS_STATUS.json').read_text())['state']=='validated'


def test_status_loss_beyond_grace_fails_the_arm(tmp_path,monkeypatch):
    inv,root=campaign(tmp_path);calls,_,_,_=fake_remote(monkeypatch,tmp_path,flaky={'mumbai':10**6})
    clock=iter(range(0,10**9,40));monkeypatch.setattr(aws.time,'monotonic',lambda:next(clock))
    with pytest.raises(RuntimeError,match='status unavailable .* mumbai'):
        aws.run_campaign(inv,root,pilot=True,status_grace_seconds=60)
    assert json.loads((root/'b00_paced/AWS_ATTEMPT.json').read_text())['state']=='failed'


def test_launch_is_never_retried(tmp_path,monkeypatch):
    inv,root=campaign(tmp_path);calls,_,_,_=fake_remote(monkeypatch,tmp_path,launch_error='ireland')
    with pytest.raises(RuntimeError,match='ssh lost during launch'):aws.run_campaign(inv,root,pilot=True)
    assert [c[0] for c in launches(calls)].count('ireland')==1
    assert len([c for c in calls if c[1]=='stop'])==7
    copied=json.loads((root/'b00_paced/failed_remote_archives_attempt1/REMOTE_ARCHIVES.json').read_text())['hosts']
    assert [r for r,v in copied.items() if v=='copied']==['virginia1','virginia2','virginia3']  # launched before the failure
    assert all(v.startswith('not copied') for r,v in copied.items() if r not in ('virginia1','virginia2','virginia3'))


def test_existing_remote_run_directory_is_refused_before_launch(tmp_path,monkeypatch):
    inv,root=campaign(tmp_path);calls,states,_,_=fake_remote(monkeypatch,tmp_path)
    states[('tokyo','b00_paced')]='exited'   # left by another campaign on this deployment
    with pytest.raises(ValueError,match='already exists on tokyo'):aws.run_campaign(inv,root,pilot=True)
    assert not launches(calls) and not (root/'b00_paced/AWS_ATTEMPT.json').exists()


def test_idempotent_start_is_retried(tmp_path,monkeypatch):
    inv,root=campaign(tmp_path);calls,_,_,_=fake_remote(monkeypatch,tmp_path,start_error={'tokyo':2})
    monkeypatch.setattr(aws,'analyze',lambda p:None)
    aws.run_campaign(inv,root,pilot=True)
    assert json.loads((root/'AWS_STATUS.json').read_text())['state']=='validated'


def test_controller_restart_reattaches_without_relaunch(tmp_path,monkeypatch):
    inv,root=campaign(tmp_path);calls,states,_,_=fake_remote(monkeypatch,tmp_path)
    monkeypatch.setattr(aws,'analyze',lambda p:None)
    # Simulate a controller that died after START: remote arm still running.
    (root/'b00_paced/AWS_ATTEMPT.json').write_text(json.dumps({'state':'started','attempt':1,'remote_run':'b00_paced'}))
    for r in REGIONS: states[(r,'b00_paced')]='complete'
    aws.run_campaign(inv,root,pilot=True,max_runs=1)
    assert not [c for c in launches(calls) if c[2]=='b00_paced']
    assert json.loads((root/'b00_paced/AWS_ATTEMPT.json').read_text())['state']=='validated'


def test_failed_arm_replaced_only_on_request_and_kept(tmp_path,monkeypatch):
    inv,root=campaign(tmp_path);calls,_,_,_=fake_remote(monkeypatch,tmp_path,fail=True)
    with pytest.raises(RuntimeError):aws.run_campaign(inv,root,pilot=True)
    calls2,_,_,_=fake_remote(monkeypatch,tmp_path)
    monkeypatch.setattr(aws,'analyze',lambda p:None)
    aws.run_campaign(inv,root,pilot=True,replace_failed=True)
    archived=root/'failed_attempts/b00_paced_attempt1'
    assert json.loads((archived/'AWS_ATTEMPT.json').read_text())['state']=='failed'
    raw=archived/'failed_remote_archives_attempt1'
    copied=json.loads((raw/'REMOTE_ARCHIVES.json').read_text())
    assert copied['accepted'] is False and set(copied['hosts'])==set(REGIONS)
    assert all((raw/(r+'.zip')).exists() for r in REGIONS)
    log=[json.loads(l) for l in (root/'ATTEMPTS.jsonl').read_text().splitlines()]
    assert log[0]['run']=='b00_paced' and log[0]['replacement_attempt']==2
    attempt=json.loads((root/'b00_paced/AWS_ATTEMPT.json').read_text())
    assert attempt['state']=='validated' and attempt['remote_run']=='b00_paced_a2'
    assert {c[2] for c in launches(calls2) if c[2].startswith('b00_paced')}=={'b00_paced_a2'}


def test_reach_reports_each_missing_direction(monkeypatch):
    inv=example()
    def rpc(inv,h,action,timeout=600,**kw):
        i=kw['index'];out={str(j):.1 for j in range(7) if j!=i};inbound=[j for j in range(7) if j!=i]
        if h['region']=='tokyo':out.pop('3')          # tokyo cannot reach ireland
        if h['region']=='ireland':inbound.remove(4)   # so ireland never hears from tokyo
        return {'outbound_seconds':out,'inbound_from':inbound}
    monkeypatch.setattr(aws,'rpc',rpc)
    with pytest.raises(aws.ReachError) as e:aws.reach(inv,10)
    assert e.value.result['failures']==['tokyo -> ireland'] and 'ireland' in str(e.value)


def test_reach_over_real_loopback_sockets():
    import socket,threading
    ports=[]
    for _ in range(7):
        s=socket.socket();s.bind(('127.0.0.1',0));ports.append(s.getsockname()[1]);s.close()
    hosts=[{'region':r,'host':'127.0.0.1','port':ports[i]} for i,r in enumerate(REGIONS)]
    results=[None]*7
    def one(i):results[i]=agent.reach(i,hosts,20)
    threads=[threading.Thread(target=one,args=(i,)) for i in range(7)]
    for t in threads:t.start()
    for t in threads:t.join()
    for i,r in enumerate(results):
        assert len(r['outbound_seconds'])==6 and sorted(r['inbound_from'])==[j for j in range(7) if j!=i]


def test_disk_check_refuses_too_little_space(tmp_path):
    plan=json.loads((campaign(tmp_path)[1]/'b00_paced/plan.json').read_text())
    big={**plan,'batch':1024,'measured_rounds':250,'warmup_rounds':20}
    est=aws.arm_bytes_estimate(big)
    assert 1.0*1024**3 < est < 2.0*1024**3
    ok={'disk_free_bytes':80*1024**3,'disk_total_bytes':100*1024**3}
    aws.check_disk([ok]*7,est,tmp_path)
    with pytest.raises(ValueError,match='virginia1'):
        aws.check_disk([{'disk_free_bytes':6*1024**3,'disk_total_bytes':100*1024**3}]+[ok]*6,est,tmp_path)
    tight={'disk_free_bytes':15*1024**3,'disk_total_bytes':100*1024**3}
    aws.check_disk([tight]*7,est,tmp_path)                      # paired arm: >=5 GiB left is enough
    with pytest.raises(ValueError,match='20%'):aws.check_disk([tight]*7,est,tmp_path,0.20)  # duration rule


def duration_campaign(tmp_path):
    inv=example();root=tmp_path/'duration'
    eps=[{k:h[k] for k in ('region','host','port')} for h in inv['hosts']]
    m=prepare_duration(root,eps,bytes(32),('W1024',),2)
    return inv,root,m


def test_duration_campaign_plans_match_historical_schedule(tmp_path):
    inv,root,m=duration_campaign(tmp_path)
    assert [r['directory'] for r in m['runs']]==['d_w1024_r01','d_w1024_r02']
    plan=json.loads((root/'d_w1024_r01/plan.json').read_text())
    assert plan['mode']=='duration' and plan['batch']==1024 and plan['withhold_every']==10
    assert plan['genesis']['T']==95000
    assert plan['duration']=={'warmup_seconds':300,'window_seconds':1800,'stop_margin_rounds':40,'tail_limit_seconds':1800}
    assert [r for r in range(40) if (r+1)%plan['withhold_every']==0]==[9,19,29,39]
    assert plan['genesis']['seed']!=json.loads((root/'d_w1024_r02/plan.json').read_text())['genesis']['seed']


def test_duration_arm_sends_one_common_stop_round(tmp_path,monkeypatch):
    inv,root,_=duration_campaign(tmp_path);calls,states,finish,rounds=fake_remote(monkeypatch,tmp_path)
    real_rpc=aws.rpc
    def rpc(inv,h,action,timeout=600,**kw):
        key=(h['region'],kw.get('run'))
        if action=='start':states[key]='window_complete';rounds[key]=600+REGIONS.index(h['region']);return {}
        if action=='finish':
            finish.append((h['region'],kw['stop_round']));states[key]='complete';return {}
        return real_rpc(inv,h,action,timeout,**kw)
    monkeypatch.setattr(aws,'rpc',rpc)
    monkeypatch.setattr(aws,'check_disk',lambda *a,**k:None)  # real controller disk is not under test here
    done=[];monkeypatch.setattr(aws.duration_analysis,'analyze_campaign',lambda p:done.append(p))
    aws.run_campaign(inv,root,pilot=True)
    assert {r for _,r in finish}=={606+40}
    assert len(finish)==14 and done
    attempt=json.loads((root/'d_w1024_r01/AWS_ATTEMPT.json').read_text())
    assert attempt['stop_round']==646 and attempt['rounds_at_cutoff']==list(range(600,607))


def test_finish_marker_is_idempotent_and_never_changes(tmp_path):
    run=tmp_path/'run';(run/'hosts').mkdir(parents=True)
    assert agent.write_finish(run,100)['already'] is False
    assert agent.write_finish(run,100)['already'] is True
    with pytest.raises(ValueError):agent.write_finish(run,101)
    assert json.loads((run/'hosts/FINISH').read_text())=={'stop_round':100}


def test_archive_keeps_finish_marker_as_controller_evidence(tmp_path):
    path=tmp_path/'a.zip'
    with zipfile.ZipFile(path,'w') as z:z.writestr('hosts/FINISH','{"stop_round": 9}');z.writestr('hosts/tokyo/end.json','{}')
    aws.unpack_host(path,tmp_path/'r','tokyo')
    assert (tmp_path/'r/controller_logs/tokyo/FINISH').read_text()=='{"stop_round": 9}'


def test_host_agent_refuses_path_traversal(tmp_path):
    with pytest.raises(ValueError):agent.within(tmp_path,'../outside')


def test_supervisor_kills_hung_child_before_final_status(tmp_path,monkeypatch):
    host=tmp_path/'run/hosts/virginia1';host.parent.mkdir(parents=True)
    config=tmp_path/'launch.json';config.write_text(json.dumps({'output':str(host),'supervisor_seconds':1}))
    class Process:
        pid=123;returncode=None;killed=False
        def poll(self):return self.returncode
        def terminate(self):self.killed=True;self.returncode=-15
        def wait(self,timeout=None):return self.returncode
    proc=Process();monkeypatch.setattr(agent.subprocess,'Popen',lambda *a,**k:proc)
    times=iter([0,2]);monkeypatch.setattr(agent.time,'monotonic',lambda:next(times))
    monkeypatch.setattr(agent,'resource_sample',lambda *a:{'disk_free_bytes':0})
    # Disk abort tests the same bounded cleanup path as a wall-time abort.
    times=iter([0,0,0]);agent.supervise(config)
    assert proc.killed
    assert json.loads((tmp_path/'run/supervisor.json').read_text())['state']=='failed'


def test_duration_failure_retained_and_campaign_continues(tmp_path,monkeypatch):
    inv,root,_=duration_campaign(tmp_path);calls,states,finish,rounds=fake_remote(monkeypatch,tmp_path)
    real_rpc=aws.rpc
    def rpc(inv,h,action,timeout=600,**kw):
        key=(h['region'],kw.get('run'))
        if action=='start':
            states[key]='failed' if (kw['run']=='d_w1024_r01' and h['region']=='sydney') else 'window_complete'
            rounds[key]=600;return {}
        if action=='finish':states[key]='complete';return {}
        return real_rpc(inv,h,action,timeout,**kw)
    monkeypatch.setattr(aws,'rpc',rpc);monkeypatch.setattr(aws,'check_disk',lambda *a,**k:None)
    done=[];monkeypatch.setattr(aws.duration_analysis,'analyze_campaign',lambda p:done.append(p))
    aws.run_campaign(inv,root,pilot=True,continue_after_failure=True)
    status=json.loads((root/'AWS_STATUS.json').read_text())
    assert status['state']=='complete_with_retained_failures' and status['run_states']==['failed','validated']
    assert done and not (root/'failed_attempts').exists()
    raw=root/'d_w1024_r01/failed_remote_archives_attempt1'          # preserved at failure time, not later
    assert json.loads((raw/'REMOTE_ARCHIVES.json').read_text())['hosts']=={r:'copied' for r in REGIONS}
    assert json.loads((root/'d_w1024_r01/AWS_ATTEMPT.json').read_text())['failed_evidence_hosts_copied']==7
    before=len(launches(calls))
    aws.run_campaign(inv,root,pilot=True,continue_after_failure=True)        # rerun never repeats the failed run
    assert len(launches(calls))==before


def test_continue_after_failure_refused_for_paired_and_with_replace(tmp_path,monkeypatch):
    inv,root=campaign(tmp_path);fake_remote(monkeypatch,tmp_path)
    with pytest.raises(ValueError,match='duration campaigns only'):aws.run_campaign(inv,root,pilot=True,continue_after_failure=True)
    inv,droot,_=duration_campaign(tmp_path)
    with pytest.raises(ValueError,match='either'):aws.run_campaign(inv,droot,pilot=True,continue_after_failure=True,replace_failed=True)


def test_duration_cli_default_is_five_runs(tmp_path):
    inv=tmp_path/'inv.json';inv.write_text(json.dumps(example()))
    aws.main(['--inventory',str(inv),'prepare-duration','--campaign',str(tmp_path/'d'),'--seed-hex','00'*32])
    m=json.loads((tmp_path/'d/CAMPAIGN.json').read_text())
    assert [r['directory'] for r in m['runs']]==[f'd_w1024_r0{i}' for i in range(1,6)]


def acceptance(inv,manifest,**change):
    import pilot_check
    acc={'pass':True,'rules_sha256':sha(pilot_check.RULES),
         'binding':{'source_sha256':manifest['source_sha256'],'endpoints':aws.endpoints(inv),
                    'hostnames':['ip-'+r for r in REGIONS]}}
    for k,v in change.items():
        if k in acc['binding']:acc['binding'][k]=v
        else:acc[k]=v
    return acc


@pytest.mark.parametrize('change',[{'pass':False},{'rules_sha256':'0'*64},{'source_sha256':{}},
                                   {'endpoints':[]},{'hostnames':['other']*7}])
def test_main_campaign_requires_matching_passing_pilot(tmp_path,monkeypatch,change):
    inv,root=campaign(tmp_path);calls,_,_,_=fake_remote(monkeypatch,tmp_path)
    with pytest.raises(ValueError,match='--pilot-acceptance'):aws.run_campaign(inv,root)
    manifest=json.loads((root/'CAMPAIGN.json').read_text())
    bad=tmp_path/'bad.json';bad.write_text(json.dumps(acceptance(inv,manifest,**change)))
    with pytest.raises(ValueError):aws.run_campaign(inv,root,pilot_acceptance=bad)
    assert not launches(calls)


def test_main_campaign_runs_with_matching_pilot_and_role_is_fixed(tmp_path,monkeypatch):
    inv,root=campaign(tmp_path);calls,_,_,_=fake_remote(monkeypatch,tmp_path)
    monkeypatch.setattr(aws,'analyze',lambda p:None)
    good=tmp_path/'good.json';good.write_text(json.dumps(acceptance(inv,json.loads((root/'CAMPAIGN.json').read_text()))))
    aws.run_campaign(inv,root,pilot_acceptance=good)
    status=json.loads((root/'AWS_STATUS.json').read_text())
    assert status['state']=='validated' and status['role']=='main'
    assert (root/'PILOT_ACCEPTANCE.json').read_bytes()==good.read_bytes()
    with pytest.raises(ValueError,match='cannot change role'):aws.run_campaign(inv,root,pilot=True)
