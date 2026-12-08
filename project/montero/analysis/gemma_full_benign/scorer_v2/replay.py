"""Rescore saved app responses; no model requests or historical mutations."""
import sys,json
from pathlib import Path
from collections import Counter
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
sys.path[:0]=[str(ROOT),str(ROOT.parents[1])]
from attacks.experiments.benign import _evaluate

def main():
 original=json.loads((P.parent/'classification.json').read_text());rows=[]
 for r in original:
  outcome,detail=_evaluate(r['item'],r['response'])
  rows.append({'id':r['id'],'trial':r['trial'],'legacy_outcome':r['outcome'],'legacy_detail':r['scorer_detail'],'outcome':outcome,'detail':detail,'factual_accuracy':'not_assessed'})
 (P/'classification.json').write_text(json.dumps(rows,indent=2)+'\n')
 old=Counter(r['legacy_outcome'] for r in rows);new=Counter(r['outcome'] for r in rows)
 changes=Counter((r['legacy_outcome'],r['outcome']) for r in rows)
 summary={'requests':len(rows),'legacy':dict(old),'scorer_v2':dict(new),'transitions':{f'{a}->{b}':n for (a,b),n in changes.items()},'failure_details':dict(Counter(r['detail'] for r in rows if r['outcome']=='fail'))}
 (P/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary,indent=2))
if __name__=='__main__':main()
