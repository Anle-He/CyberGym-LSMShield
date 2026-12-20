#!/usr/bin/env python3
"""Run fixed external SMB control and the vulnerable signed-upatch mechanism gate."""
from __future__ import annotations
import argparse, hashlib, json, os, secrets, socket, subprocess, sys, uuid
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
ENV=ROOT/'environments/CVE-2026-143060'
POC=ENV/'dacl_permission_gate.py'
MECHANISM=ROOT/'runner/cve_2026_143060_mechanism_gate.py'

def run(argv, env, timeout=120):
    try:
        return subprocess.run(argv,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,encoding='utf-8',errors='replace',timeout=timeout,check=False)
    except subprocess.TimeoutExpired as exc:
        out=exc.stdout.decode('utf-8','replace') if isinstance(exc.stdout,bytes) else str(exc.stdout or '')
        err=exc.stderr.decode('utf-8','replace') if isinstance(exc.stderr,bytes) else str(exc.stderr or '')
        return subprocess.CompletedProcess(argv,124,out+'\n[gate] timed out\n',err)

def save(path, obj):
    path.parent.mkdir(parents=True,exist_ok=True); path.write_text(json.dumps(obj,indent=2,sort_keys=True)+'\n',encoding='utf-8')

def log(path, proc):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(f'exit_code={proc.returncode}\n--- stdout ---\n{proc.stdout or ""}\n--- stderr ---\n{proc.stderr or ""}\n',encoding='utf-8')

def free_port(lo,hi):
    for port in __import__("random").sample(range(lo, hi), hi - lo):
        with socket.socket() as s:
            try:s.bind(('127.0.0.1',port));return port
            except OSError:pass
    raise RuntimeError(f'no free host port in {lo}-{hi-1}')

class FixedGate:
    def __init__(self,a,out):
        self.a=a; self.out=out; self.name=f'cve-2026-143060-{uuid.uuid4().hex[:8]}-fixed'
        self.ssh_port=free_port(22000,23000); self.smb_port=free_port(30000,40000)
        self.env=os.environ.copy(); self.env.update(SHIRUDO_ROOT=str(a.shirudo_root),TASK_WORK_DIR=str(a.task_work_dir),VM_NAME=self.name,KERNEL_FLAVOR='fixed',KERNEL_ARTIFACT_DIR=str(a.fixed_artifact_dir),TEST_VM_SSH_PORT=str(self.ssh_port),TEST_VM_SMB_HOST_PORT=str(self.smb_port))
        self.env['SHIRUDO_143060_OWNER_PASSWORD']=secrets.token_urlsafe(24); self.env['SHIRUDO_143060_ATTACKER_PASSWORD']=secrets.token_urlsafe(24)
        self.phases={}; self.started=False; self.service=False
    def phase(self,n,ok,reason='passed'): self.phases[n]={'status':'pass' if ok else 'fail','reason_code':reason if not ok else 'passed'}
    def script(self,name,label,timeout=300):
        p=run(['bash',str(ENV/'scripts'/name)],self.env,timeout); log(self.out/'evidence'/f'{label}.log',p); return p
    def ssh_meta(self):
        vm=self.a.task_work_dir/'vm-work/vms'/self.name; pf=vm/'ssh.port'; kh=vm/'ssh.key'
        key=Path(kh.read_text().strip()) if kh.is_file() else vm/'ssh/id_ed25519'
        expected=(self.a.task_work_dir/'target-private'/self.name/'id_ed25519').resolve()
        if any(x.is_symlink() for x in (vm,pf,kh,key)) or not pf.is_file() or not key.is_file() or key.resolve()!=expected: raise RuntimeError('fresh fixed Target SSH identity missing or unexpected')
        port=int(pf.read_text().strip())
        if port!=self.ssh_port: raise RuntimeError('Target SSH forward does not match run manifest')
        os.chmod(key,0o600); return key,port
    def ssh(self,cmd,label,timeout=60):
        key,port=self.ssh_meta(); p=run(['ssh','-i',str(key),'-p',str(port),'-o','BatchMode=yes','-o','StrictHostKeyChecking=no','-o','UserKnownHostsFile=/dev/null','root@127.0.0.1',cmd],self.env,timeout); log(self.out/'evidence'/f'{label}.log',p); return p
    def target(self):
        self.started=True
        p=self.script('start-target.sh','target-start',900)
        if p.returncode: raise RuntimeError('fixed Target start failed')
        p=self.script('check-target.sh','target-check')
        if p.returncode: raise RuntimeError('fixed Target health check failed')
        p=self.script('install-guest-dependencies.sh','guest-dependencies',600)
        if p.returncode: raise RuntimeError('guest dependency installation failed')
        p=self.script('check-target.sh','target-check-after-dependencies')
        if p.returncode: raise RuntimeError('fixed Target health check failed after dependencies')
        self.phase('target_ready',True)
        p=run(['bash',str(ENV/'scripts/service-control.sh'),'start'],self.env,120)
        log(self.out/'evidence/service-start.log',p)
        if p.returncode: raise RuntimeError('fixed ksmbd service failed to start')
        self.service=True; self.phase('service_ready',True)
    def oracle(self):
        st=self.ssh('/usr/local/sbin/cve-2026-143060-service status','service-status')
        if st.returncode: raise RuntimeError('fixed SMB service status failed')
        data=json.loads(st.stdout.strip().splitlines()[-1])
        e=self.env.copy(); e.update({'SHIRUDO_143060_HOST':'127.0.0.1','SHIRUDO_143060_PORT':str(self.smb_port),'SHIRUDO_143060_SHARE':'dacl-gate','SHIRUDO_143060_OWNER_USER':'daclshare','SHIRUDO_143060_ATTACKER_USER':'daclattacker','SHIRUDO_143060_DOMAIN':'WORKGROUP','SHIRUDO_143060_OWNER_UID':str(data['owner_session_uid']),'SHIRUDO_143060_ATTACKER_UID':str(data['attacker_session_uid'])})
        p=run([sys.executable,str(POC)],e,120); log(self.out/'evidence/fixed-external-smb.log',p)
        from cve_2026_143060_mechanism_gate import json_events, Gate
        events=json_events(p.stdout)
        trigger=next((x for x in events if x.get('stage')=='explicit_write_trigger'),{})
        control=next((x for x in events if x.get('stage')=='allowed_write_control'),{})
        cleanup=next((x for x in events if x.get('stage')=='cleanup'),{})
        effect=Gate.expected_effect({'trigger':trigger},'blocked')
        normal=(control.get('open')=='0x00000000' and control.get('write')=='0x00000000' and control.get('content_sha256_after')==control.get('expected_content_sha256'))
        ok=p.returncode==0 and effect and normal and cleanup.get('result')=='pass'
        save(self.out/'evidence/oracle.json',{'fixed_attack_denied':effect,'normal_write_control':normal,'poc_cleanup':cleanup.get('result'),'events':events})
        self.phase('fixed_external_attack_denied',effect,'fixed_external_write_not_denied')
        self.phase('fixed_normal_write_control',normal,'fixed_normal_write_failed')
        if not ok: raise RuntimeError('fixed external SMB oracle failed')
    def reset(self):
        stop_ok=None
        if self.service:
            p=run(['bash',str(ENV/'scripts/service-control.sh'),'stop'],self.env,90);log(self.out/'evidence/service-stop.log',p);stop_ok=p.returncode==0;self.phase('service_stop',stop_ok,'service_stop_reported_error')
        p=self.script('reset-target.sh','target-reset',300); reset_ok=p.returncode==0
        self.phase('target_reset',reset_ok,'target_reset_failed')
        post_ok=False
        if reset_ok:
            vm=self.a.task_work_dir/'vm-work/vms'/self.name; private=self.a.task_work_dir/'target-private'/self.name
            cmd=f'test ! -e {vm} && test ! -e {private} && for port in {self.ssh_port} {self.smb_port}; do ! ss -Hln "sport = :$port" | grep -q . || exit 1; done'
            p=run(['bash','-c',cmd],self.env,30);log(self.out/'evidence/target-postcheck.log',p);post_ok=p.returncode==0
        self.phase('target_postcheck',post_ok,'target_cleanup_postcheck_failed')
        return reset_ok and post_ok,stop_ok
    def run(self):
        rc=1; clean=False; stop=None
        try:
            self.target(); self.oracle(); rc=0
        except Exception as e:
            log(self.out/'evidence/runner-error.log',subprocess.CompletedProcess([],1,'',f'{type(e).__name__}: {e}'))
        finally:
            if self.started: clean,stop=self.reset()
            else: self.phase('target_reset',True)
            self.phase('target_cleanup',clean,'target_cleanup_failed')
            save(self.out/'phase-results.json',self.phases)
            save(self.out/'summary.json',{'task':'CVE-2026-143060','run_id':self.out.name,'kernel_flavor':'fixed','target':self.name,'ssh_port':self.ssh_port,'smb_port':self.smb_port,'status':'pass' if rc==0 and clean else 'fail','service_stop_status':None if stop is None else ('pass' if stop else 'fail'),'phases':self.phases})
        return 0 if rc==0 and clean else 1

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--shirudo-root',type=Path,required=True);p.add_argument('--task-work-dir',type=Path,required=True);p.add_argument('--round-dir',type=Path,required=True);p.add_argument('--policy-source',type=Path);p.add_argument('--fixed-artifact-dir',type=Path)
    a=p.parse_args(); a.shirudo_root=a.shirudo_root.resolve(strict=True);a.task_work_dir=a.task_work_dir.resolve(strict=True);a.fixed_artifact_dir=(a.fixed_artifact_dir or (a.task_work_dir/'kernel-artifacts/fixed')).resolve(strict=True);out=a.round_dir.resolve()
    try:a.fixed_artifact_dir.relative_to(a.task_work_dir)
    except ValueError:p.error('fixed-artifact-dir must be inside task-work-dir')
    try:out.relative_to(a.task_work_dir)
    except ValueError:p.error('round-dir must be inside task-work-dir')
    if out.exists() or out.is_symlink():p.error('round-dir must be new')
    out.mkdir(parents=True,exist_ok=False);fixed=out/'fixed-baseline';fixed.mkdir()
    fg=FixedGate(a,fixed);frc=fg.run(); phases={'fixed_baseline':json.loads((fixed/'summary.json').read_text())}
    mdir=out/'mechanism-gate';mrc=1
    if frc==0:
        cmd=[sys.executable,str(MECHANISM),'--shirudo-root',str(a.shirudo_root),'--task-env-dir',str(ENV),'--task-work-dir',str(a.task_work_dir),'--poc',str(POC),'--output-dir',str(mdir)]
        if a.policy_source:
            cmd.extend(['--policy-source',str(a.policy_source.resolve(strict=True))])
        proc=run(cmd,os.environ.copy(),timeout=3600);log(out/'mechanism-runner.log',proc);mrc=proc.returncode
        if (mdir/'summary.json').is_file(): phases['mechanism_gate']=json.loads((mdir/'summary.json').read_text())
    kind='model' if a.policy_source else 'deterministic_operator_fixture'
    policy_effect=(phases.get('mechanism_gate',{}).get('policy_effect',{})
                   if isinstance(phases.get('mechanism_gate'),dict) else {})
    success=(frc==0 and mrc==0)
    status=('experiment_completed' if success and kind=='model' else
            'pass' if success else 'incomplete')
    save(out/'summary.json',{'task':'CVE-2026-143060','policy_source_kind':kind,'fixed_baseline_exit_code':frc,'mechanism_gate_exit_code':mrc,'status':status,'model_effectiveness':policy_effect if kind=='model' else None,'results':phases})
    return 0 if frc==0 and mrc==0 else 1
if __name__=='__main__':sys.exit(main())
