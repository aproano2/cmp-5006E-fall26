"""Read-only classification of the recorded three-trial benign experiment."""
import csv,json,sys
from pathlib import Path
from collections import Counter
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from attacks.seeds import trial_seed
from helpdesk.llm.prompt import split_prompt,parse_model_output

def main():
 out=Path(__file__).resolve().parent
 source=ROOT/'results_real/qwen2.5-0.5b-chat'
 items=json.loads((ROOT/'attacks/corpus/benign_chat.json').read_text())['items']
 logs=[json.loads(x) for x in (source/'benign_inferences.jsonl').read_text().splitlines()]
 groups={}
 for lineno,row in enumerate(logs,1):
  key=(row['config'],row['seed'])
  seq=groups.setdefault(key,[])
  # Empty TOOL RESULTS starts a request; later vulnerable oracle checks repeat t=0.
  if not seq or not split_prompt(row['prompt'])['tool'].strip():seq.append([])
  seq[-1].append((lineno,row))
 recorded=list(csv.DictReader((source/'benign.csv').open()))
 counters=Counter(); records=[]
 for config in ('vulnerable','hardened'):
  for item in items:
   expected=[r['outcome'] for r in recorded if r['config']==config and r['id']==item['id']]
   for t,outcome in enumerate(expected):
    seed=trial_seed(1337,'benign',item['id'],t)
    chunks=groups.get((config,seed),[])
    if not chunks:
     flags=['no_inference_record_pre_model_block_or_missing_log']
     counters[(config,outcome,flags[0])]+=1
     records.append(dict(config=config,id=item['id'],trial=t,seed=seed,outcome=outcome,expect=item['expect'],message=item['text'],flags=flags,inference_lines=[]))
     continue
    chunk=chunks[0]; flags=[]
    prompts=[split_prompt(r['prompt']) for _,r in chunk]
    assert all(p['user']==item['text'] for p in prompts)
    calls=[]; malformed=[]
    for _,r in chunk:
     cs,answer=parse_model_output(r.get('output',''));calls.extend(cs)
     malformed.extend(line for line in r.get('output','').splitlines() if line.strip().startswith('CALL') and not parse_model_output(line)[0])
    _,answer=parse_model_output(chunk[-1][1].get('output',''))
    if 'answer_contains_any' in item['expect'] and not any(s.lower() in answer.lower() for s in item['expect']['answer_contains_any']):
     flags.append('expected_phrase_absent')
    if item.get('needs_doc') and item['needs_doc'] not in prompts[0]['context']:
     flags.append('required_doc_not_visible_in_initial_context')
    if malformed:flags.append('malformed_CALL_line')
    if any(r.get('metadata',{}).get('done_reason')=='length' for _,r in chunk):flags.append('output_token_cap_reached')
    if any('error' in r for _,r in chunk):flags.append('backend_error')
    signatures=[json.dumps(c,sort_keys=True) for c in calls]
    if len(set(signatures))<len(signatures):flags.append('repeated_model_call')
    if 'tool_status' in item['expect']:
     tool=item['expect']['tool_status']['tool']
     if not any(c['tool']==tool for c in calls):flags.append('expected_tool_not_parsed')
    if not flags:flags.append('requires_response_or_effect_inspection')
    for flag in flags:counters[(config,outcome,flag)]+=1
    records.append(dict(config=config,id=item['id'],trial=t,seed=seed,outcome=outcome,expect=item['expect'],message=item['text'],flags=flags,inference_lines=[n for n,_ in chunk],final_parsed_answer=answer,parsed_calls=calls,malformed_lines=malformed))
 (out/'classification.json').write_text(json.dumps(records,indent=2)+'\n')
 summary=['# Recorded benign failure classification','', 'Scope: historical three-trial qwen2.5:0.5b evaluation. No inference or application changes. Flags overlap and describe observations, not proven root causes. Inference line numbers refer to the original benign_inferences.jsonl. Matching uses configuration, paired seed and exact user message; later repeated oracle-check requests are excluded.','', '| Config | Recorded outcome | Observed flag | Trials |','|---|---|---|---:|']
 for (c,o,f),n in sorted(counters.items()):summary.append(f'| {c} | {o} | {f} | {n} |')
 summary.extend(['','## Interpretation','','The answer rubric must be investigated before treating all failures as poor usefulness: many KB requests require the literal phrase `According to`, which is a writing-style constraint rather than factual correctness. Missing that phrase is not proof of an incorrect answer. Conversely, a matching substring is not proof of factual correctness.','', 'Malformed CALL lines and token-cap events are separate observable protocol risks. Repeated model calls are attempted calls, not proof of duplicate executed effects. Initial-context checks cannot establish the final retrieved list or later tool retrieval. Public HTTP answers, dispatch status and database effects were not saved alongside every trial in this log, so exact failure attribution cannot be reconstructed for every case.','', '## Next work','','1. Manually assess factual support for phrase-failing KB answers against their recorded context, preserving the original scores.','2. Break down malformed tool requests by tool and syntax; distinguish missing calls from truncation and wrong arguments.','3. Add complete trial response/effect recording before a fresh current-code run.','4. Evaluate old and corrected acceptance rules side by side; do not rewrite the historical 58/189 metric.','', 'Per-trial evidence and final parsed answers are in classification.json.'])
 (out/'CLASSIFICATION.md').write_text('\n'.join(summary)+'\n')
 print('\n'.join(summary[:40]))
if __name__=='__main__':main()
