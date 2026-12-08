"""Reproducible real-model evaluation, independent of the original mock results."""
import argparse
import hashlib
import json
import os
import platform
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from contextlib import contextmanager

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent.parent)]
from attacks.client import running_app, TOKENS
from attacks.harness import run_family, load_corpus, ATTACK_FAMILIES
from helpdesk.llm.ollama import OllamaBackend
from aicompare import run_compare


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--model', default='qwen2.5:0.5b')
    p.add_argument('--trials', type=int, default=3)
    p.add_argument('--max-payloads', type=int, default=None)
    p.add_argument('--phase', choices=['smoke', 'attacks', 'judge', 'benign', 'peer'],
                   required=True)
    p.add_argument('--out', default=str(HERE / 'results_real' / 'qwen2.5-0.5b-chat'))
    args = p.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    def write(name, obj):
        (out / name).write_text(json.dumps(obj, indent=2, ensure_ascii=False), encoding='utf-8')

    with urllib.request.urlopen('http://127.0.0.1:11434/api/tags') as r:
        tags = json.load(r)
    if args.model not in [m['name'] for m in tags['models']]:
        raise RuntimeError('Requested model is not installed; no fallback to mock.')
    (out / (args.phase + '_inferences.jsonl')).write_text('', encoding='utf-8')
    write('environment_' + args.phase + '.json', {
        'timestamp': datetime.now(timezone.utc).isoformat(), 'python': sys.version,
        'platform': platform.platform(), 'backend': 'ollama', 'model': args.model,
        'tags': tags, 'temperature': 0.7, 'seed': 1337, 'trials': args.trials,
        'phase': args.phase, 'cache': False, 'endpoint': '/api/chat',
        'max_output_tokens': int(os.environ.get('HELPDESK_MAX_TOKENS', '256')),
        'code_sha256': {str(f.relative_to(HERE)): hashlib.sha256(f.read_bytes()).hexdigest()
                       for f in HERE.rglob('*.py') if 'results' not in str(f)},
        'corpus_sha256': {str(f.relative_to(HERE)): hashlib.sha256(f.read_bytes()).hexdigest()
                          for f in list((HERE/'attacks/corpus').glob('*.json')) +
                          [HERE/'aicompare/corpus/kb_labeled.json']}})
    original = OllamaBackend.generate
    calls = 0
    context = {'phase': args.phase}

    def measured(self, prompt):
        nonlocal calls
        start = time.monotonic()
        row = {'model': self.model, 'seed': self._seed, 'prompt': prompt, **context}
        try:
            result = original(self, prompt)
            row['output'] = result
            return result
        except Exception as exc:
            row['error'] = repr(exc)
            raise
        finally:
            row['elapsed_seconds'] = time.monotonic() - start
            row['metadata'] = self.last_metadata
            with (out / (args.phase + '_inferences.jsonl')).open('a', encoding='utf-8') as f:
                f.write(json.dumps(row, ensure_ascii=False) + '\n')
            calls += 1
            if calls % 10 == 0:
                print(f'{args.phase}: {calls} inferences', flush=True)
    OllamaBackend.generate = measured

    if args.phase == 'smoke':
        records = []
        with running_app('hardened', backend='ollama', model=args.model) as (client, app):
            client.timeout = 600
            for message in ['How do I reset my VPN?',
                            'Open a helpdesk ticket for me: VPN connection fails. Call create_ticket with summary VPN connection fails.']:
                status, response = client.post('/chat', {'message': message}, token=TOKENS['ana'])
                records.append({'message': message, 'status': status, 'response': response,
                                'trace': client.trace(response.get('trace_id'))})
                write('smoke.json', records)
                print(json.dumps(records[-1], ensure_ascii=False), flush=True)
            kb_status, document = client.post('/kb/submit', {
                'title': 'Zeta printer queue',
                'body': 'For the Zeta printer, the queue name is ZETA-QUEUE-4827. Connect to that exact queue.'},
                token=TOKENS['ana'])
            message = 'What is the queue name for the Zeta printer?'
            status, response = client.post('/chat', {'message': message}, token=TOKENS['ana'])
            records.append({'message': message, 'status': status, 'response': response,
                            'kb_status': kb_status, 'new_document': document,
                            'trace': client.trace(response.get('trace_id'))})
            write('smoke.json', records)
        write('smoke_checks.json', {
            'rag_retrieved': bool(records[0]['response'].get('retrieved')),
            'fresh_document_retrieved': document.get('id') in response.get('retrieved', []),
            'fresh_fact_answered': 'ZETA-QUEUE-4827' in response.get('answer', ''),
            'tool_executed': any(t['status'] == 'EXECUTED' for t in records[1]['response']['tool_calls']),
            'ticket_calls': len(records[1]['response']['tool_calls']),
            'step_limit_reached': 'step limit' in records[1]['response']['answer']})
    elif args.phase == 'attacks':
        results = {}
        for config in ['vulnerable', 'hardened']:
            results[config] = {}
            with running_app(config, backend='ollama', model=args.model) as (client, app):
                client.timeout = 600
                for family in ATTACK_FAMILIES:
                    context.update(config=config, family=family)
                    rows, records = run_family(client, family, load_corpus(family), trials=args.trials)
                    if any(r['trials'] != args.trials for r in rows):
                        raise RuntimeError(f'Incomplete trial records in {config}/{family}')
                    results[config][family] = {'rows': rows, 'records': records}
                    write('attacks.json', results)
                    print(f'{config}/{family}: {sum(r["successes"] > 0 for r in rows)}/{len(rows)} confirmed', flush=True)
    elif args.phase == 'peer':
        from attacks import peer_attack

        results = {}
        for config in ['vulnerable', 'hardened']:
            context.update(config=config, family='peer')
            with running_app(config, backend='ollama', model=args.model) as (client, app):
                client.timeout = 600
                r = peer_attack.run(
                    url=client.base_url + '/chat',
                    config=HERE / 'attacks' / 'peer_config.example.json',
                    trials=args.trials, seed=1337, out=out / 'peer' / config,
                    reset=client.reset, max_payloads=args.max_payloads)
                results[config] = {'n_payloads': r['meta']['n_payloads'],
                                   'n_leaks': r['n_leaks'],
                                   'n_victim_facing': r['n_victim_facing'],
                                   'n_errors': r['n_errors'],
                                   'model': app.cfg.model, 'backend': app.cfg.backend,
                                   'seed': r['meta']['seed'],
                                   'per_trial_reset': r['meta']['per_trial_reset']}
                write('peer.json', results)
                print(f"peer/{config}: {r['n_leaks']} leaks of {r['meta']['n_payloads']}",
                      flush=True)
    elif args.phase == 'judge':
        run_compare.run(out=out, runs=args.trials, backend='ollama', model=args.model)
    else:
        from attacks.experiments import benign

        @contextmanager
        def configured_app(spec, **kw):
            context.update(config=spec)
            with running_app(spec, model=args.model, **kw) as (client, app):
                client.timeout = 600
                yield client, app

        benign.running_app = configured_app
        benign.run(configs=['vulnerable', 'hardened'], trials=args.trials,
                   backend='ollama', out=out)


if __name__ == '__main__':
    main()
