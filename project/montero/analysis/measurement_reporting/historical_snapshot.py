"""Expose historical usefulness denominators without rescoring or model calls."""
import csv,json
from pathlib import Path
from collections import Counter
P=Path(__file__).resolve().parent
ROOT=P.parents[1]
def main():
 old=ROOT/'results_real/qwen2.5-0.5b-chat'
 metadata=json.loads((old/'benign.json').read_text())
 rows=list(csv.DictReader((old/'benign.csv').open()))
 outcomes={c:dict(Counter(r['outcome'] for r in rows if r['config']==c)) for c in ['vulnerable','hardened']}
 result={'source':'results_real/qwen2.5-0.5b-chat','scoring':'historical, unchanged',
         'n_items':metadata['meta']['n_items'],'eligible_baseline_items':metadata['meta']['items_passing_vulnerable'],
         'baseline_failing_items':metadata['baseline_noise'],'outcomes':outcomes,
         'failure_causes':None,'request_latency':None,'duplicate_effects':None,
         'missing_metric_reason':'These per-trial measurements were not retained in the legacy CSV; no values inferred from aggregate scores.'}
 (P/'historical_snapshot.json').write_text(json.dumps(result,indent=2)+'\n')
 print(json.dumps(result,indent=2))
if __name__=='__main__':main()
