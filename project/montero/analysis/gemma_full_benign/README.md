# Arellano experiment: full hardened benign corpus

This experiment was run on the `capstone/arellano-work` branch. The parent
folder was renamed from `tulcan` to `arellano` there, and to `montero` (the team
folder) for the course submission.
That move does not change authorship of inherited implementation, earlier
results or independently supplied peer material. Historical paths inside raw
artifacts remain as originally recorded.

Run from the project workspace:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 montero/analysis/gemma_full_benign/run.py
PYTHONDONTWRITEBYTECODE=1 python3 montero/analysis/gemma_full_benign/summarize.py
```

The runner refuses to overwrite an existing execution log. Every completed trial
is saved immediately. There are 189 hardened requests, not 189 requests per
configuration: 63 corpus cases times three trials. The vulnerable baseline is
historical. Each trial starts with a fresh synthetic store. No approval is
automatically granted and no real email or password change occurs.

Generation uses local `gemma4:e4b`, `num_predict=-1`, temperature 0.7 and the
existing per-case seeds. Ten requests are followed by a 20-second cooldown,
except the final batch. The app's existing per-generation timeout and step cap
remain. Factual accuracy requires external review and is not scored here.
