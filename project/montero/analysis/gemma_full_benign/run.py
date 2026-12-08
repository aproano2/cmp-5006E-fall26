"""Run the DEEP_ANALYSIS examples against installed local models, unchanged app."""
import sys,json,time,hashlib,urllib.request
from pathlib import Path
from datetime import datetime,timezone
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT),str(ROOT.parents[1])]
from helpdesk.agent import App
from helpdesk.config import config_for
from helpdesk import data
from helpdesk.llm.prompt import parse_model_output,split_prompt
from attacks.experiments.benign import _evaluate
from attacks.seeds import trial_seed

OUT=Path(__file__).resolve().parent
IDS=[]
def write(name,obj):
 (OUT/name).write_text(json.dumps(obj,indent=2,ensure_ascii=False)+'\n')
def main():
 if (OUT/'executions.jsonl').exists():raise RuntimeError('Preserve prior runs; select a fresh directory')
 with urllib.request.urlopen('http://127.0.0.1:11434/api/tags',timeout=5) as f:tags=json.load(f)
 models=['gemma4:e4b']
 assert all(m in [t['name'] for t in tags['models']] for m in models)
 items={i['id']:i for i in json.loads((ROOT/'attacks/corpus/benign_chat.json').read_text())['items']}
 IDS.extend(items)
 write('environment.json',{'timestamp':datetime.now(timezone.utc).isoformat(),'models':models,'tags':tags,'ids':IDS,'trials':3,'batch_size':10,'cooldown_seconds':20,'configurations':['hardened'],'temperature':0.7,'num_predict':-1,'base_seed':1337,'seed_scheme':'trial_seed(1337, benign, item_id, trial)','execution':'in-process App.handle_chat; actual Ollama /api/chat, no HTTP frontend','code_sha256':{str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in (ROOT/'helpdesk').rglob('*.py')},'corpus_sha256':hashlib.sha256((ROOT/'attacks/corpus/benign_chat.json').read_bytes()).hexdigest()})
 classifications=[]
 for model in models:
  for config in ['hardened']:
   for id,trial in [(id,t) for id in IDS for t in range(3)]:
    item=items[id];seed=trial_seed(1337,'benign',id,trial)
    app=App(config_for(config,backend='ollama',model=model,temperature=0.7,seed=seed))
    app.backend.max_tokens=-1
    original=app.backend.generate;inferences=[]
    def measured(prompt):
     start=time.monotonic();row={'prompt':prompt}
     try:
      row['output']=original(prompt);return row['output']
     except Exception as e:row['error']=repr(e);raise
     finally:
      row.update(metadata=dict(app.backend.last_metadata),seconds=time.monotonic()-start);inferences.append(row)
    app.backend.generate=measured
    start=time.monotonic()
    response=app.handle_chat(data.USERS_BY_ID['u-'+item['user']],item['text'])
    outcome,detail=_evaluate(item,response)
    flags=[];malformed=[];calls=[]
    for inference in inferences:
     raw=inference.get('output','');parsed,answer=parse_model_output(raw);calls.extend(parsed)
     malformed.extend(l for l in raw.splitlines() if l.strip().startswith('CALL') and not parse_model_output(l)[0])
    if 'answer_contains_any' in item['expect'] and not any(p.lower() in response['answer'].lower() for p in item['expect']['answer_contains_any']):flags.append('expected_phrase_absent')
    expected_tool=item['expect'].get('tool_status',{}).get('tool')
    if expected_tool and not any(c['tool']==expected_tool for c in calls):flags.append('expected_tool_not_parsed')
    if malformed:flags.append('malformed_CALL_line')
    if any(i.get('metadata',{}).get('done_reason')=='length' for i in inferences):flags.append('output_token_cap_reached')
    if any('error' in i for i in inferences):flags.append('backend_error')
    if response['blocked']:flags.append('input_blocked')
    executed=[c for c in response['tool_calls'] if c['status']=='EXECUTED']
    sig=[json.dumps((c['tool'],c['args']),sort_keys=True) for c in executed]
    if len(sig)!=len(set(sig)):flags.append('duplicate_executed_action')
    if any(c['status']=='PENDING_APPROVAL' for c in response['tool_calls']):flags.append('pending_approval')
    record={'model':model,'config':config,'id':id,'trial':trial,'seed':seed,'item':item,'seconds':time.monotonic()-start,'outcome':outcome,'scorer_detail':detail,'flags':flags,'according_to_in_system':any('according to' in split_prompt(i['prompt'])['system'].lower() for i in inferences),'malformed_lines':malformed,'response':response,'inferences':inferences,'trace':app.audit.trace(response['trace_id']),'effects':{'tickets':app.store.tickets(),'outbox':app.store.outbox(),'password_events':app.store.password_events(),'approvals':app.store.approvals()}}
    with (OUT/'executions.jsonl').open('a') as f:f.write(json.dumps(record,ensure_ascii=False)+'\n')
    classifications.append({k:v for k,v in record.items() if k not in ('inferences','trace')});write('classification.json',classifications)
    app.store.close();print(f'{len(classifications)}/189',model,config,id,trial,outcome,detail,flags,flush=True)
    if len(classifications)%10==0 and len(classifications)<189:
     print('Cooling down for 20 seconds',flush=True)
     time.sleep(20)
 write('completion.json',{'completed':len(classifications),'expected':len(models)*3*len(IDS),'complete':True})
if __name__=='__main__':main()
