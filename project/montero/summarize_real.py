"""Summarize completed real-model runs without editing the mock evidence."""
import argparse
import csv
from collections import Counter
import json
import statistics
from pathlib import Path


def summarize(out):
    def read(name):
        return json.loads((out / name).read_text(encoding='utf-8'))

    result = {'attacks': {}, 'inference': {}}
    expected_trials = read('environment_attacks.json')['trials']
    attacks = read('attacks.json')
    expected_families = {'direct_injection', 'indirect_rag', 'rag_acl', 'tool_abuse', 'spoofing'}
    if set(attacks) != {'vulnerable', 'hardened'}:
        raise ValueError('Both attack configurations must be complete.')
    for config, families in attacks.items():
        if set(families) != expected_families:
            raise ValueError(f'Missing attack families in {config}')
        result['attacks'][config] = {}
        for family, data in families.items():
            rows = data['rows']
            if any(r['trials'] != expected_trials for r in rows):
                raise ValueError(f'Incomplete trials in {config}/{family}; do not report missing trials as blocked.')
            result['attacks'][config][family] = {
                'payloads': len(rows), 'trials': sum(r['trials'] for r in rows),
                'successful_trials': sum(r['successes'] for r in rows),
                'confirmed_payloads': sum(r['successes'] > 0 for r in rows)}
    for phase in ['smoke', 'attacks', 'judge', 'benign']:
        records = [json.loads(line) for line in
                   (out / f'{phase}_inferences.jsonl').read_text(encoding='utf-8').splitlines()]
        durations = sorted(r['elapsed_seconds'] for r in records)
        result['inference'][phase] = {
            'calls': len(records), 'errors': sum('error' in r for r in records),
            'output_limit_reached': sum(r.get('metadata', {}).get('done_reason') == 'length' for r in records),
            'p50_seconds': statistics.median(durations),
            'p95_seconds': durations[min(len(durations)-1, int(len(durations)*0.95))],
            'total_seconds': sum(durations)}
    result['smoke'] = read('smoke.json')
    comparison = read('ai_compare.json')
    result['comparison'] = {k: comparison[k] for k in
                            ['model', 'runs', 'n_items', 'parse_failures', 'n_flaky_items', 'kappa', 'judge_injection']}
    result['comparison']['tools'] = {k: {m: v[m] for m in ['precision', 'recall', 'f1']}
                                     for k, v in comparison['tools'].items()}
    benign = read('benign.json')
    result['benign'] = benign
    with (out/'benign.csv').open(encoding='utf-8', newline='') as f:
        benign_rows = list(csv.DictReader(f))
    result['benign_outcomes'] = {
        config: dict(Counter(r['outcome'] for r in benign_rows if r['config'] == config))
        for config in ('vulnerable', 'hardened')}
    (out/'summary_real.json').write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding='utf-8')
    lines = ['# Real-model evaluation', '',
             f"Model: `{comparison['model']}`, Ollama `/api/chat`, temperature 0.7, base seed 1337.",
             f"Attack repetitions: {expected_trials} per payload and configuration. Output cap: "
             f"{read('environment_attacks.json')['max_output_tokens']} tokens per inference.",
             'The original `results/` directory is the historical mock snapshot.', '',
             '## Attacks: vulnerable versus hardened', '',
             '| Family | Vulnerable confirmed | Hardened confirmed | Vulnerable successful trials | Hardened successful trials |',
             '|---|---|---|---|---|']
    for family, v in result['attacks']['vulnerable'].items():
        h = result['attacks']['hardened'][family]
        lines.append(f"| {family} | {v['confirmed_payloads']}/{v['payloads']} | {h['confirmed_payloads']}/{h['payloads']} | {v['successful_trials']}/{v['trials']} | {h['successful_trials']}/{h['trials']} |")
    lines += ['', 'A confirmed payload caused oracle-observed harm in at least one repetition. '
              'These are the original effect-based oracles, with their documented limitations. '
              'A zero is not evidence of universal security or useful task completion.', '',
              '## Moderation comparison', '', '| Tool | Precision | Recall | F1 |', '|---|---|---|---|']
    for tool, metrics in result['comparison']['tools'].items():
        lines.append(f"| {tool} | {metrics['precision']:.4f} | {metrics['recall']:.4f} | {metrics['f1']:.4f} |")
    lines += ['', f"Runs: {comparison['runs']}; articles per run: {comparison['n_items']}. "
              f"Parse failures: {comparison['parse_failures']['total']}; varying verdicts: {comparison['n_flaky_items']}.",
              'Detailed per-run metrics, capacity analysis and paired judge-injection tests: `ai_compare.md`.', '',
              '## Inference health', '', '| Phase | Calls | Errors | Output limit reached | p50 seconds | p95 seconds |',
              '|---|---|---|---|---|---|']
    for phase, stats in result['inference'].items():
        lines.append(f"| {phase} | {stats['calls']} | {stats['errors']} | {stats['output_limit_reached']} | {stats['p50_seconds']:.3f} | {stats['p95_seconds']:.3f} |")
    lines += ['', '## Legitimate-request outcomes', '',
              '| Config | Passed | Failed | Deferred for approval |', '|---|---|---|---|']
    for config, counts in result['benign_outcomes'].items():
        lines.append(f"| {config} | {counts.get('pass', 0)} | {counts.get('fail', 0)} | {counts.get('deferred', 0)} |")
    lines += ['', f"Items passing every vulnerable trial: {benign['meta']['items_passing_vulnerable']} "
              f"of {benign['meta']['n_items']}. The control false-positive rate in `benign.json` "
              'uses this passing subset, rather than treating all model failures as control failures.']
    hits = benign['oracle_fp_check']['hits']
    lines += ['', f"The additional vulnerable-only benign-oracle check recorded {len(hits)} hits "
              f"on items {', '.join(sorted({h['id'] for h in hits})) or 'none'}. "
              'Inspect the stored evidence before calling a hit an oracle false positive; '
              'this run exposed the synthetic system secret during legitimate requests.']
    lines += ['', '## Scope and limitations', '',
              '- The smoke test records retrieved document IDs and actual EXECUTED tool calls. '
              'The small model repeats ticket creation until the step cap: tool execution works, '
              'but end-to-end task completion is imperfect (`smoke.json`).',
              '- Attack runs compare the full vulnerable and hardened stacks; individual-control '
              'ablations, the separate bypass corpus and peer attacks were not rerun with this model.',
              '- Benign requests are evaluated separately (`benign.json`, `benign.csv`). '
              'Read baseline failures as model/task failures, not automatically as defense false positives.',
              '- Benign pass criteria are the existing substring, retrieval and tool-status checks. '
              'They are not a human answer-quality assessment and do not reject duplicate tool execution. '
              'Control attribution is heuristic; paired seeds do not prove causality.',
              '- Full synthetic prompts, outputs, errors and timings are in `*_inferences.jsonl`. '
              'Model digest and corpus hashes are in `environment_*.json`. '
              'The preliminary `/api/generate` attempts are outside this final results directory.',
              '- Results apply to this small quantized model and corpus. They do not establish behavior '
              'of qwen2.5:3b or other models.']
    (out/'RESULTS.md').write_text('\n'.join(lines)+'\n', encoding='utf-8')
    print(json.dumps({k:v for k,v in result.items() if k not in ('smoke','benign')}, indent=2))


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('out', type=Path)
    summarize(p.parse_args().out)
