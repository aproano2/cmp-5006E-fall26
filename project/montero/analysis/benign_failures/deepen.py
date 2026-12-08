"""Compare historical protocol failures without changing scored evidence."""
import json,re
from pathlib import Path
from collections import Counter
P=Path(__file__).resolve().parent
rows=json.loads((P/'classification.json').read_text())
logs=[json.loads(l) for l in (P.parents[1]/'results_real/qwen2.5-0.5b-chat/benign_inferences.jsonl').read_text().splitlines()]
summary={};examples=[]
for c in ['vulnerable','hardened']:
 counts=Counter()
 for r in rows:
  if r['config']!=c or r['outcome']!='fail':continue
  flags=r['flags']; malformed=r.get('malformed_lines',[])
  tags=[]
  if 'expected_phrase_absent' in flags:
   counts['phrase_failures']+=1
   if any('According to' in logs[n-1]['prompt'].split('### CONTEXT')[0] for n in r['inference_lines']):counts['phrase_explicitly_requested_in_system_prompt']+=1
  if 'expected_tool_not_parsed' in flags:
   counts['missing_expected_tool']+=1
   if malformed:tags.append('missing_expected_tool_with_malformed_CALL')
   if not malformed and not r.get('parsed_calls'):tags.append('missing_expected_tool_without_any_CALL')
   if r.get('parsed_calls'):tags.append('other_tool_parsed_instead')
  if malformed:
   if any(re.match(r'CALL\s+(?:kb[:\-]|u-)',x) for x in malformed):tags.append('document_or_user_id_in_tool_position')
   if any(re.match(r'CALL\s+(?:lookup_employee|reset_password|send_email|search_kb|create_ticket)\b',x) for x in malformed):tags.append('known_tool_with_invalid_CALL_syntax')
  for tag in tags:counts[tag]+=1
  if tags:examples.append(dict(config=c,id=r['id'],trial=r['trial'],tags=tags,lines=r['inference_lines'],malformed=malformed,parsed_calls=r.get('parsed_calls',[])))
 summary[c]=dict(counts)
(P/'protocol_breakdown.json').write_text(json.dumps({'counts':summary,'trials':examples},indent=2)+'\n')
print(json.dumps(summary,indent=2))
