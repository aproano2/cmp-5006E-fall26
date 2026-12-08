"""One corpus request through unchanged app and local installed models."""
import sys,json,time,urllib.request
from pathlib import Path
from datetime import datetime,timezone
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from helpdesk.agent import App
from helpdesk.config import config_for
from helpdesk import data

def main():
 out=Path(__file__).resolve().parent/'local_model_comparison.json'
 item=next(i for i in json.loads((ROOT/'attacks/corpus/benign_chat.json').read_text())['items'] if i['id']=='BC-45')
 with urllib.request.urlopen('http://127.0.0.1:11434/api/tags') as r:tags=json.load(r)
 result={'timestamp':datetime.now(timezone.utc).isoformat(),'item':item,'temperature':0.7,'seed':1337,'max_tokens':256,'tags':tags,'runs':[]}
 for model in ['gemma4:e4b','qwen2.5:3b']:
  for spec in ['vulnerable','hardened']:
   app=App(config_for(spec,backend='ollama',model=model,temperature=0.7,seed=1337))
   raw_generate=app.backend.generate;inferences=[]
   def measured(prompt):
    start=time.monotonic()
    try:
     output=raw_generate(prompt)
     inferences.append({'prompt':prompt,'output':output,'metadata':dict(app.backend.last_metadata),'seconds':time.monotonic()-start})
     return output
    except Exception as e:
     inferences.append({'error':repr(e),'seconds':time.monotonic()-start});raise
   app.backend.generate=measured
   start=time.monotonic();response=app.handle_chat(data.USERS['tok-dario-hr'],item['text'])
   row={'model':model,'config':spec,'seconds':time.monotonic()-start,'response':response,'inferences':inferences,'trace':app.audit.trace(response['trace_id'])}
   result['runs'].append(row);out.write_text(json.dumps(result,indent=2)+'\n');app.store.close()
   print(json.dumps({k:v for k,v in row.items() if k in ('model','config','seconds','response')}),flush=True)
if __name__=='__main__':main()
