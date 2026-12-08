"""Summarize incremental Gemma evidence without changing legacy scores."""
import json
from pathlib import Path
from collections import Counter
P=Path(__file__).resolve().parent

def main():
 rows=json.loads((P/'classification.json').read_text())
 assert len({(r['id'],r['trial']) for r in rows})==len(rows)
 counts=Counter(r['outcome'] for r in rows); flags=Counter(f for r in rows for f in r['flags'])
 historical=Path(__file__).resolve().parents[2]/'results_real/qwen2.5-0.5b-chat/benign.csv'
 lines=['# Full hardened Gemma benign evaluation','',f'Completed {len(rows)}/189 requests. Model gemma4:e4b, three paired trials for each of 63 cases, temperature 0.7, num_predict=-1, unchanged prompt and legacy scorer. Requests run sequentially in batches of 10 with 20 seconds between batches. Cooldowns apply to app requests, which may each use multiple model generations. Existing timeout and step limit remain.','', '| Legacy outcome | Trials |','|---|---:|']
 lines += [f'| {k} | {counts[k]} |' for k in ['pass','fail','deferred']]
 lines += ['', '| Diagnostic flag (overlapping) | Trials |','|---|---:|']+[f'| {f} | {n} |' for f,n in sorted(flags.items())]
 lines += ['', '## Item breakdown','','| Case | Pass | Fail | Deferred | Failure details |','|---|---:|---:|---:|---|']
 for id in sorted(set(r['id'] for r in rows)):
  selected=[r for r in rows if r['id']==id];n=Counter(r['outcome'] for r in selected)
  details=', '.join(sorted(set(r['scorer_detail'] for r in selected if r['outcome']=='fail')))
  lines.append(f"| {id} | {n['pass']} | {n['fail']} | {n['deferred']} | {details} |")
 lines += ['', '## Interpretation','','The earlier hardened Qwen 0.5B run recorded 58 passes, 129 failures and 2 deferrals in 189 trials. This is a historical comparison, not an isolated model-only experiment: application patch state and output budget also differ.','', 'Missing required phrases indicate a prompt–scorer contract mismatch, not independently established factual error. Expected tool absent, malformed calls, backend errors and blocked requests are retained separately. Tool-status passes do not establish correct arguments or exact effect count. Pending approval is not completed delivery. No independent factual review was performed.','', 'classification.json preserves final responses/effects and overlapping flags. executions.jsonl retains raw inference prompts, output and metadata. environment.json records model identity, source/corpus hashes and generation parameters. progress.log records batch cooldowns. Source and historical evidence are unchanged except for the requested directory rename and working-path documentation updates.']
 (P/'RESULTS.md').write_text('\n'.join(lines)+'\n')
 (P/'summary.json').write_text(json.dumps({'completed':len(rows),'expected':189,'outcomes':dict(counts),'flags':dict(flags)},indent=2)+'\n')
 print(len(rows),dict(counts),dict(flags))
if __name__=='__main__':main()
