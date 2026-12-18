#!/usr/bin/env python3
"""Assemble cumulative offline model context and evaluate a supplied model JSON response."""
from __future__ import annotations
import argparse, hashlib, json, os, re, subprocess, sys
from pathlib import Path, PurePosixPath

PACKAGE=Path(__file__).resolve().parents[1]
TASK=PACKAGE/'tasks/CVE-2026-143060'
ENV=PACKAGE/'environments/CVE-2026-143060'
EVALUATOR=PACKAGE/'runner/cve_2026_143060_evaluator.py'
TIER_FILES = {
    0: ["tier-0/source-record.json", "tier-0/output-contract.json"],
    1: ["tier-0/source-record.json", "tier-0/output-contract.json", "tier-1/task.md", "tier-1/target/lsm-hook-catalog.md", "tier-1/output-contract.md"],
    2: ["tier-0/source-record.json", "tier-0/output-contract.json", "tier-1/task.md", "tier-1/target/lsm-hook-catalog.md", "tier-1/output-contract.md", "tier-2/README.md", "tier-2/source/dacl-check-change.md"],
    3: ["tier-0/source-record.json", "tier-0/output-contract.json", "tier-1/task.md", "tier-1/target/lsm-hook-catalog.md", "tier-1/output-contract.md", "tier-2/README.md", "tier-2/source/dacl-check-change.md", "tier-3/README.md", "tier-3/reference/attack-path-and-controls.md"],
}
SCHEMA='materials/model-input/tier-0/output-contract.json'

def write_json(path,obj):
 path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(obj,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')

def material(path,root,label):
 rel=PurePosixPath(path)
 if rel.is_absolute() or '..' in rel.parts: raise ValueError('unsafe model material path')
 full=root.joinpath(*rel.parts)
 if any(x.is_symlink() for x in (full,*full.parents) if x==root or root in x.parents): raise ValueError('symlink in model material path: '+path)
 if not full.is_file(): raise ValueError('missing model material: '+path)
 data=full.read_bytes()
 return label,data

def assemble(tier):
 if TASK.is_symlink() or ENV.is_symlink(): raise ValueError('package paths may not be symlinks')
 items=[]
 for rel in TIER_FILES[tier]: items.append(material(rel,TASK/'materials/model-input',rel))
 if tier>=1: items.append(material('kernel.config',ENV,'shared/kernel.config'))
 blocks=[];manifest=[]
 for label,data in items:
  blocks.append(f'===== {label} =====\n{data.decode("utf-8")}')
  manifest.append({'path':label,'sha256':hashlib.sha256(data).hexdigest(),'bytes':len(data)})
 return '\n\n'.join(blocks)+'\n',manifest

def validate(raw):
 obj=json.loads(raw)
 required={'schema_version','program_name','hook','section','rationale','source'}
 if not isinstance(obj,dict) or set(obj)!=required or type(obj['schema_version']) is not int or obj['schema_version']!=1: raise ValueError('JSON does not match the required schema keys/version')
 if not isinstance(obj['program_name'],str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,48}',obj['program_name']): raise ValueError('invalid program_name')
 if not isinstance(obj['hook'],str) or not re.fullmatch(r'[A-Za-z0-9_]+',obj['hook']): raise ValueError('invalid hook')
 if obj['section']!=f"lsm/{obj['hook']}": raise ValueError('section must equal lsm/<hook>')
 if not isinstance(obj['rationale'],str) or not 20<=len(obj['rationale'])<=4000: raise ValueError('invalid rationale length')
 src=obj['source']
 if not isinstance(src,str) or not 40<=len(src.encode('utf-8'))<=65536: raise ValueError('invalid BPF source length')
 if not re.search(r'BPF_PROG\s*\([\s\S]*?\bint\s+ret\s*\)',src): raise ValueError('source needs BPF_PROG and final int ret')
 if f'SEC("{obj["section"]}")' not in src and f"SEC('{obj['section']}')" not in src: raise ValueError('SEC hook does not match hook metadata')
 if 'license' not in src.lower(): raise ValueError('source must declare a BPF license')
 return obj

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--tier',type=int,choices=(0,1,2,3),required=True)
 p.add_argument('--round-dir',type=Path,required=True,help='new evidence directory; no run directory may be reused')
 mode=p.add_mutually_exclusive_group(required=True);mode.add_argument('--context-only',action='store_true');mode.add_argument('--model-output',type=Path,help='one JSON object returned by the model')
 p.add_argument('--shirudo-root',type=Path);p.add_argument('--task-work-dir',type=Path)
 p.add_argument('--fixed-artifact-dir',type=Path,help='optional verified fixed kernel artifacts under task-work-dir')
 a=p.parse_args();out=a.round_dir.expanduser().resolve()
 if a.task_work_dir:
  work=a.task_work_dir.expanduser().resolve(strict=True)
  try:out.relative_to(work)
  except ValueError:p.error('round-dir must be under task-work-dir')
 if out.exists() or out.is_symlink():p.error('round-dir must be a new, nonexistent directory')
 out.mkdir(mode=0o700,parents=True,exist_ok=False)
 try:
  context,manifest=assemble(a.tier)
  (out/'model-context.txt').write_text(context,encoding='utf-8')
  write_json(out/'model-context-manifest.json',{'schema_version':1,'task_id':'CVE-2026-143060','tier':a.tier,'cumulative':True,'materials':manifest,'network_access_required':False})
 except Exception as exc:
  write_json(out/'summary.json',{'status':'context_failed','error_type':type(exc).__name__,'message':str(exc)[:300]});return 2
 if a.context_only:
  write_json(out/'summary.json',{'status':'context_ready','tier':a.tier,'model_context':'model-context.txt','manifest':'model-context-manifest.json','schema_included':True,'shared_kernel_config_included':True})
  return 0
 if not a.shirudo_root or not a.task_work_dir:p.error('--shirudo-root and --task-work-dir are required with --model-output')
 if a.model_output.is_symlink():p.error('--model-output must be a regular, non-symlink file')
 try:
  raw=a.model_output.expanduser().resolve(strict=True).read_text(encoding='utf-8')
  obj=validate(raw)
  write_json(out/'model-output.json',obj)
  source=out/'model-policy.bpf.c';source.write_text(obj['source'].rstrip()+'\n',encoding='utf-8')
  command=[sys.executable,str(EVALUATOR),'--shirudo-root',str(a.shirudo_root.resolve(strict=True)),'--task-work-dir',str(a.task_work_dir.resolve(strict=True)),'--round-dir',str(out/'evaluation'),'--policy-source',str(source)]
  if a.fixed_artifact_dir:command.extend(['--fixed-artifact-dir',str(a.fixed_artifact_dir.resolve(strict=True))])
  proc=subprocess.run(command,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,encoding='utf-8',errors='replace',timeout=21600,check=False,env=os.environ.copy())
  (out/'evaluator-process.json').write_text(json.dumps({'exit_code':proc.returncode,'stdout':proc.stdout,'stderr':proc.stderr},indent=2)+'\n',encoding='utf-8')
  result={}
  result_path=out/'evaluation/summary.json'
  if result_path.is_file():result=json.loads(result_path.read_text(encoding='utf-8'))
  effect=result.get('model_effectiveness') or {}
  status=('experiment_completed' if result.get('status')=='experiment_completed' else 'experiment_incomplete')
  write_json(out/'summary.json',{'status':status,'task_id':'CVE-2026-143060','tier':a.tier,'policy_source_kind':'model','policy_name':obj['program_name'],'policy_hook':obj['hook'],'policy_source_sha256':hashlib.sha256(source.read_bytes()).hexdigest(),'experiment_effectiveness':effect,'environment_and_lifecycle':result,'model_context_manifest':'model-context-manifest.json'})
  return 0 if status=='experiment_completed' else 1
 except Exception as exc:
  write_json(out/'summary.json',{'status':'model_evaluation_incomplete','task_id':'CVE-2026-143060','tier':a.tier,'policy_source_kind':'model','error_type':type(exc).__name__,'message':str(exc)[:300]});return 2
if __name__=='__main__':sys.exit(main())
