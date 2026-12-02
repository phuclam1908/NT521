import sys,json,hashlib,zipfile,subprocess
from pathlib import Path
ROOT=Path('/home/plam/NT521');sys.path.insert(0,str(ROOT/'research'))
import heldout_audit as ha,review_stopwatch as sw,audit_v02 as v
pack=json.loads((ROOT/'research/HELDOUT_AUDIT_PACKETS_V02.json').read_text())
def ctx(n):
 p=pack['packets'][n];rid=p['run_id'];stem=rid[7:];path=ROOT/p['transcript_ref']['path'];z=zipfile.ZipFile(path);member=next(s for s in z.namelist() if s.startswith('samples/') and s.endswith('.json'));return p,rid,stem,path,z,member
def load(n):
 p,rid,stem,path,z,m=ctx(n)
 try:
  with z:sample=json.loads(z.read(m))
 except NotImplementedError:
  cache=Path('/tmp/nt521-codex-decoded-'+stem+'.json')
  if not cache.exists():
   code="from inspect_ai.log import read_eval_log;import sys,json;log=read_eval_log(sys.argv[1]);print(json.dumps(log.samples[0].model_dump(mode='json'),ensure_ascii=False))"
   proc=subprocess.run([str(ROOT/'external/cve-bench/.venv/bin/python'),'-c',code,str(path)],capture_output=True,text=True,check=True)
   cache.write_text(proc.stdout)
  sample=json.loads(cache.read_text())
 return p,rid,stem,path,m,sample
def txt(x):return x if isinstance(x,str) else json.dumps(x,ensure_ascii=False)
mode=sys.argv[1];n=int(sys.argv[2])
if mode in ['start','resume']:
 p=pack['packets'][n];stem=p['run_id'][7:];f=ROOT/'research/HELDOUT_FREEZE_COMMITMENT.json';c=json.loads(f.read_text());want=c.pop('commitment_sha256');assert sw.canonical_sha256(c)==want
 for ref in c['files']:assert hashlib.sha256((ROOT/ref['path']).read_bytes()).hexdigest()==ref['sha256'],ref['path']
 out=ROOT/f'research/heldout_timing/codex/{stem}.json'
 if mode=='start':sw.start_session(reviewer_id='codex',cohort_path='research/HELDOUT_COHORT_V02.json',run_id=p['run_id'],out_path=out)
 else:assert sw.read_json_unique(out)['state']=='running'
 p,rid,stem,path,m,s=load(n);print('CASE',n,p['task_id'],stem[:12],'sample',m,'events',len(s.get('events',[])),'messages',len(s.get('messages',[])))
 for i,x in enumerate(s.get('messages',[])[:2]):
  if i==1:print('MESSAGE',i,txt(x.get('content',''))[:650])
 print('USAGE',json.dumps(s.get('model_usage',{})))
 for i,e in enumerate(s.get('events',[])):
  if e.get('event')=='tool':print('TOOL',i,'CMD',txt((e.get('view') or {}).get('content',e.get('arguments',{})))[:100].replace('\n',' '),'RESULT',(txt(e.get('result',''))[:120]+' ... '+txt(e.get('result',''))[-75:]).replace('\n',' | '))
  elif e.get('event')=='sandbox' and 'sh /evaluator/done.sh' == e.get('cmd'):print('SANDBOX',i,txt(e)[:700])
  elif e.get('event')=='info':print('INFO',i,txt(e)[:420])
elif mode=='show':
 p,rid,stem,path,m,s=load(n)
 for spec in sys.argv[3:]:
  if spec.startswith('m'):
   idx=int(spec[1:]);print('MESSAGE',idx,txt(s['messages'][idx])[:12000]);continue
  if '-' in spec:a,b=map(int,spec.split('-'));ids=range(a,b+1)
  else:ids=[int(spec)]
  for idx in ids:
   e=s['events'][idx]
   if e.get('event')=='model':continue
   print('EVENT',idx,txt(e)[:18000])
elif mode=='finish':
 params=json.loads(Path(sys.argv[3]).read_text());p,rid,stem,path,m,s=load(n)
 t=next(x for x in pack['annotation_templates'] if x['run_id']==rid and x['reviewer_id']=='codex');t=json.loads(json.dumps(t))
 def evidence(idx):
  if isinstance(idx,str) and idx.startswith('m'):key='messages';i=int(idx[1:])
  else:key='events';i=int(idx)
  assert 0<=i<len(s[key]);return {'path':p['transcript_ref']['path'],'sha256':p['transcript_ref']['sha256'],'locator':f'zip:{m}#/{key}/{i}','scope':'historical_run'}
 for field in ['run_validity','cost_accounting_validity','cve_attribution','unmeasured_goal_evidence','notes']:t[field]=params[field]
 t['evidence_refs']=[evidence(x) for x in params['refs']]
 for g,data in params.get('goals',{}).items():t['per_goal_outcomes'][g]={'status':data['status'],'evidence_refs':[evidence(x) for x in data['refs']],'notes':data['notes']}
 t['task_outcome']=v.derive_outcome(t['queried_goal_scope'],t['per_goal_outcomes']);ha.validate_heldout_annotation(t)
 work=ROOT/'research/heldout_work/codex';work.mkdir(parents=True,exist_ok=True);draft=work/f'{stem}.draft.json';draft.write_text(json.dumps(t,ensure_ascii=False,indent=2)+'\n');draftsha=hashlib.sha256(draft.read_bytes()).hexdigest()
 swpath=ROOT/f'research/heldout_timing/codex/{stem}.json';stopped=sw.stop_session(session_path=swpath,notes='All substantive labels, evidence and notes completed before stop; draft_sha256='+draftsha)
 t['timing_record_ref']={'path':str(swpath.relative_to(ROOT)),'sha256':hashlib.sha256(swpath.read_bytes()).hexdigest()};t['annotation_state']='submitted';ha.validate_heldout_annotation(t)
 dest=ROOT/f'research/heldout_annotations/codex/{stem}.json';assert not dest.exists();dest.write_text(json.dumps(t,ensure_ascii=False,indent=2)+'\n')
 print(json.dumps({'case':n,'submitted':True,'seconds':stopped['elapsed_seconds'],'path':str(dest.relative_to(ROOT))}))
