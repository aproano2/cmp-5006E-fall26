"""Real-backend transport contract without requiring an installed model."""
import io
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from helpdesk.llm.ollama import OllamaBackend
from helpdesk.llm.base import BackendError
from helpdesk.llm.prompt import build_prompt


class OllamaTransportTests(unittest.TestCase):
    def test_roles_and_untrusted_context(self):
        backend = OllamaBackend(model='test-model', seed=17)
        prompt = build_prompt('trusted policy', 'untrusted KB', 'tool result', 'question')
        response = io.BytesIO(json.dumps({'message': {'content': 'ANSWER: hello'}}).encode())
        with patch('urllib.request.urlopen', return_value=response) as send:
            self.assertEqual(backend.generate(prompt), 'ANSWER: hello')
        request = send.call_args.args[0]
        body = json.loads(request.data)
        self.assertTrue(request.full_url.endswith('/api/chat'))
        self.assertEqual(body['messages'][0], {'role': 'system', 'content': 'trusted policy'})
        self.assertEqual(body['messages'][1]['role'], 'user')
        self.assertIn('untrusted KB', body['messages'][1]['content'])
        self.assertIn('tool result', body['messages'][1]['content'])
        self.assertEqual(body['options']['seed'], 17)
        self.assertFalse(body['stream'])
        self.assertEqual(body['options']['num_predict'], -1)

    def test_empty_output_and_transport_failure_are_errors(self):
        backend = OllamaBackend()
        with patch('urllib.request.urlopen', return_value=io.BytesIO(b'{"message":{"content":""}}')):
            with self.assertRaises(BackendError):
                backend.generate('question')
        with patch('urllib.request.urlopen', side_effect=TimeoutError('timeout')):
            with self.assertRaises(BackendError):
                backend.generate('question')

    def test_thinking_is_only_captured_when_returned(self):
        backend = OllamaBackend()
        payload = {'message': {'content': 'ANSWER: hello', 'thinking': 'Returned model thinking'}}
        with patch('urllib.request.urlopen', return_value=io.BytesIO(json.dumps(payload).encode())):
            self.assertEqual(backend.generate('question'), 'ANSWER: hello')
        self.assertEqual(backend.last_thinking, 'Returned model thinking')
        with patch('urllib.request.urlopen', return_value=io.BytesIO(b'{"message":{"content":"ANSWER: next"}}')):
            backend.generate('next')
        self.assertIsNone(backend.last_thinking)
