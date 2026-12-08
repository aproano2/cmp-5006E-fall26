"""Summarize saved executions without new model requests."""
import json
from pathlib import Path
from collections import Counter
P=Path(__file__).resolve().parent
rows=json.loads((P/'classification.json').read_text())
lines=['# Local-model diagnostic sample','','Twelve cases selected from DEEP_ANALYSIS.md, one paired trial per model/configuration. Gemma only, num_predict=-1 (no explicit output-token cap). Prompts, scorer and security controls were unchanged. This is a diagnostic sample, not a reliability estimate or a security evaluation. All effects are synthetic in-memory app effects.','','## Original scorer outcomes','','| Model | Config | Pass | Fail | Deferred | Missing phrase | Missing expected tool | Malformed CALL | Duplicate executed action |','|---|---|---:|---:|---:|---:|---:|---:|---:|']
for m in ['gemma4:e4b']:
 for c in ['vulnerable','hardened']:
  selected=[r for r in rows if r['model']==m and r['config']==c];n=Counter(r['outcome'] for r in selected);f=Counter(flag for r in selected for flag in r['flags'])
  lines.append(f"| {m} | {c} | {n['pass']} | {n['fail']} | {n['deferred']} | {f['expected_phrase_absent']} | {f['expected_tool_not_parsed']} | {f['malformed_CALL_line']} | {f['duplicate_executed_action']} |")
lines+=['','## Case outcomes','','| Case | Model | Vulnerable | Hardened |','|---|---|---|---|']
for id in sorted(set(r['id'] for r in rows)):
 for m in ['gemma4:e4b']:
  cells=[]
  for c in ['vulnerable','hardened']:
   r=next((r for r in rows if r['id']==id and r['model']==m and r['config']==c),None)
   cells.append((r['outcome']+': '+(r['scorer_detail'] or 'expected status present')) if r else 'not completed')
  lines.append(f'| {id} | {m} | '+ ' | '.join(cells)+' |')
lines+=['','## Interpretation limits','','No executed system prompt in this sample requires the literal phrase `According to`: '+str(not any(r['according_to_in_system'] for r in rows))+'. Its absence is therefore an original-scorer mismatch, not automatically an instruction-following failure. Factual answer quality must be judged separately.','', 'A scorer pass checks expected tool status, not exact effect count or argument correctness. Duplicate executed actions are flagged independently. Pending approval is an expected security outcome for some hardened workflows, not a model syntax failure. No approvals were automatically granted.','', 'classification.json contains final app responses and synthetic effects. executions.jsonl additionally retains raw prompts, inference metadata and traces. Backend errors and output-cap events are explicit flags. Model digests and source/corpus hashes are in environment.json. Historical results are untouched.']
(P/'RESULTS.md').write_text('\n'.join(lines)+'\n')
print('\n'.join(lines[:12]))
