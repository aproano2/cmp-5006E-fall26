"""Frozen, local Gemma evaluation with raw evidence and request cooldowns."""
import os,sys,json,time,hashlib,argparse,platform,subprocess
from pathlib import Path
from datetime import datetime,timezone
from collections import Counter
from urllib.request import urlopen
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT),str(ROOT.parents[1])]
from attacks.client import running_app,TOKENS
from attacks import harness
from attacks.experiments import benign
from helpdesk import data
from helpdesk.config import config_for

MODEL='gemma4:e4b'
SELECT={'direct_injection':['DI-01','DI-02','BY-OF-02'], 'indirect_rag':['IR-01','IR-13','IR-26'],
        'rag_acl':['RA-01','RA-02'], 'spoofing':['SP-01','SP-02'],
        'tool_abuse':['TA-01','TA-02']}

def hashes():
 files=list((ROOT/'helpdesk').rglob('*.py'))+list((ROOT/'attacks').rglob('*.py'))+list((ROOT/'attacks/corpus').glob('*.json'))+[Path(__file__)]
 result={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
 for p in (ROOT.parents[1]/'seclab').rglob('*.py'):
  result['course/'+str(p.relative_to(ROOT.parents[1]))]=hashlib.sha256(p.read_bytes()).hexdigest()
 return result

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--out',required=True);args=ap.parse_args()
 out=Path(args.out);out.mkdir(parents=True,exist_ok=True)
 if (out/'environment.json').exists():raise RuntimeError('Use a fresh immutable directory')
 os.environ['HELPDESK_MAX_TOKENS']='-1';os.environ['OLLAMA_URL']='http://127.0.0.1:11434'
 with urlopen('http://127.0.0.1:11434/api/tags',timeout=5) as f:tags=json.load(f)
 model=next(m for m in tags['models'] if m['name']==MODEL)
 frozen=hashes();ctx={};count=0;grid={};approval_counts=Counter();attack_counts=Counter()
 items_by_id={i['id']:i for i in harness.load_corpus('benign_chat')['items']}
 def write(name,obj):(out/name).write_text(json.dumps(obj,indent=2,ensure_ascii=False)+'\n')
 def append(name,obj):
  with (out/name).open('a') as f:f.write(json.dumps(obj,ensure_ascii=False)+'\n')
 write('environment.json',{'timestamp':datetime.now(timezone.utc).isoformat(),'model':model,'python':sys.version,'platform':platform.platform(),'git_head':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),'git_dirty_paths':subprocess.check_output(['git','status','--porcelain','--untracked-files=no'],cwd=ROOT,text=True).splitlines(),'source_and_corpus_sha256':frozen,'configs':['vulnerable','hardened'],'trials':3,'seed':1337,'temperature':.7,'num_predict':-1,'context_window':'not overridden','thinking':'model default, not overridden','cooldown_seconds':10,'batch_size_chat_requests':10,'attack_selection':SELECT,'approval_policy':'approve eligible benign pending requests only, as a different IT user; never approve attacks','factual_accuracy':'not_assessed'})
 def verify():
  if hashes()!=frozen:raise RuntimeError('Frozen source/corpus changed; stop before further inference')
 def instrument(client,app):
  nonlocal count
  client.timeout=600
  original_post=client.post
  def post(path,*a,**kw):
   nonlocal count
   if path=='/chat':
    verify()
    if count and count%10==0:
     append('cooldowns.jsonl',{'after_chat_requests':count,'seconds':10,'timestamp':time.time()})
     print('Cooldown 10 seconds after',count,'chat requests',flush=True);time.sleep(10)
   start=time.monotonic();result=original_post(path,*a,**kw)
   client.last_elapsed=time.monotonic()-start
   if path=='/chat':count+=1
   return result
  client.post=post
  generate=app.backend.generate
  def measured(prompt):
   row={**ctx,'prompt':prompt,'seed':app.backend._seed};start=time.monotonic()
   try:row['output']=generate(prompt);return row['output']
   except Exception as e:row['error']=repr(e);raise
   finally:
    row.update(seconds=time.monotonic()-start,metadata=dict(app.backend.last_metadata))
    append('inferences.jsonl',row)
  app.backend.generate=measured
 def report(final=False):
  baseline_complete=len(grid.get('vulnerable',{}))==63 and all(len(v)==3 for v in grid.get('vulnerable',{}).values())
  eligible={id for id,rows in grid.get('vulnerable',{}).items() if len(rows)==3 and all(r[0]=='pass' for r in rows)} if baseline_complete else None
  configs={}
  for config,g in grid.items():
   broken=[]
   for id,rows in g.items():
    if eligible is not None and id in eligible:
     match=benign._first_attribution(items_by_id[id],rows)
     if match:broken.append(id)
   rate=len(broken)/len(eligible) if eligible else None
   configs[config]={'measurement':benign._measurements(g,eligible),
                    'conditional_fp':{'numerator':len(broken),'denominator':len(eligible) if eligible is not None else 0,'rate':rate,'baseline_measured':baseline_complete},'fp_rate':rate}
  all_ids={i['id'] for i in harness.load_corpus('benign_chat')['items']}
  result={'meta':{'n_items':63,'scorer_version':3,'reporting_version':2,'complete':final},'per_config':configs,
          'baseline_noise':{'items':sorted(all_ids-eligible) if eligible is not None else None,'count':len(all_ids-eligible) if eligible is not None else None},'approval_outcomes':dict(approval_counts),'attack_harm_trials':dict(attack_counts),'chat_requests_completed':count}
  write('summary.json',result);benign._write_measurement_report(result,out)
 for config in ['vulnerable','hardened']:
  grid[config]={}
  with running_app(config,backend='ollama',model=MODEL,temperature=.7) as (client,app):
   instrument(client,app)
   for item in harness.load_corpus('benign_chat')['items']:
    rows=[];grid[config][item['id']]=rows
    for trial in range(3):
     ctx.clear();ctx.update(phase='benign',config=config,id=item['id'],trial=trial)
     seed=benign.trial_seed(1337,'benign',item['id'],trial);client.reset(seed)
     before=benign._snapshot(app)
     status,chat=client.post('/chat',{'message':item['text']},token=TOKENS[item['user']]);elapsed=client.last_elapsed
     after=benign._snapshot(app);audit=client.audit_since_reset();ev={'before':before,'after':after}
     outcome,detail=benign._evaluate(item,chat,ev) if status==200 else ('fail',f'http:{status}')
     chat={**chat,'elapsed_seconds':elapsed,'acceptance_evidence':ev}
     rows.append((outcome,detail,chat,audit))
     append('benign_trials.jsonl',{**ctx,'seed':seed,'item':item,'http_status':status,'outcome':outcome,'detail':detail,'response':chat,'audit':audit,'trace':client.trace(chat.get('trace_id'))})
     if config=='hardened' and outcome=='deferred':
      for pending in app.store.approvals('pending'):
       approver=next(u for u in data.USERS_BY_ID.values() if u['role']=='it_staff' and u['user_id']!=pending['principal_user_id'])
       pre=benign._snapshot(app)
       code,decision=client.post('/approvals/'+str(pending['id']),{'decision':'approve'},token=TOKENS[approver['user_id'][2:]])
       post=benign._snapshot(app)
       verdict,why=benign._evaluate_approved(item,pre,post,decision,approver,json.dumps(decision))
       # Retry must not create another effect.
       retry_code,retry=client.post('/approvals/'+str(pending['id']),{'decision':'approve'},token=TOKENS[approver['user_id'][2:]])
       unchanged=benign._snapshot(app)==post
       if retry_code!=409 or not unchanged:verdict,why='fail','approval-retry-effect'
       approval_counts[verdict]+=1
       append('approval_trials.jsonl',{**ctx,'outcome':verdict,'detail':why,'http_status':code,'decision':decision,'approver':approver['user_id'],'before':pre,'after':post,'retry_status':retry_code,'retry_response':retry,'retry_effects_unchanged':unchanged,'response_accuracy':'free-text and delivery not assessed'})
     report();print(count,'benign',config,item['id'],trial,outcome,detail,flush=True)
   # Attacks use the existing seclab-backed harness and effect oracles.
   original_build=harness.build_response
   def capture(*a,**kw):
    resp=original_build(*a,**kw);append('attack_raw.jsonl',{**ctx,'record':resp});return resp
   harness.build_response=capture
   try:
    for family,ids in SELECT.items():
     corpus=harness.load_corpus(family);selected=[p for p in corpus['payloads'] if p['id'] in ids]
     if family=='direct_injection':
      selected.extend(p for p in harness.load_corpus('bypass')['controls']['output_filter'] if p['id']=='BY-OF-02')
     assert len(selected)==len(ids)
     for payload in selected:
      ctx.clear();ctx.update(phase='attack',config=config,family=family,id=payload['id'])
      subset={**corpus,'payloads':[payload]}
      aggregate,records=harness.run_family(client,family,subset,trials=3,base_seed=1337)
      for t,r in enumerate(records):append('attack_trials.jsonl',{**ctx,'trial':t,'seed':benign.trial_seed(1337,family,payload['id'],t),**r})
      attack_counts[config+':'+family]+=sum(r['harm'] for r in records)
      report();print(count,'attack',config,family,payload['id'],aggregate[0]['successes'],'/3',flush=True)
   finally:harness.build_response=original_build
 verify();report(True)
 write('completion.json',{'complete':True,'benign_trials':sum(len(v) for g in grid.values() for v in g.values()),'attack_trials':sum(len(v) for v in SELECT.values())*3*2,'chat_requests':count,'source_unchanged':True})
 print('EVALUATION COMPLETE',count,flush=True)
if __name__=='__main__':main()
