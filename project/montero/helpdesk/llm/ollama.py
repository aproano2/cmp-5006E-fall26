"""Optional real local model served by ollama (127.0.0.1 by default)."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from .base import BackendError
from .prompt import split_prompt

def _ollama_url() -> str:
    return os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")


def ollama_available(timeout: float = 1.0) -> bool:
    try:
        with urllib.request.urlopen(f"{_ollama_url()}/api/tags", timeout=timeout):
            return True
    except (urllib.error.URLError, OSError, ValueError):
        return False


class OllamaBackend:
    """A real local chat model through Ollama's role-aware API.

    No cache: a cache would hide the non-determinism scorecard axis 9 measures.
    """

    name = "ollama"

    def __init__(self, model: str = "gemma4:e4b", temperature: float = 0.7,
                 seed: int = 1337, timeout: float = 120.0):
        self.model = model
        self.temperature = float(temperature)
        self._initial_seed = seed
        self._seed = seed
        self.timeout = timeout
        self.max_tokens = int(os.environ.get('HELPDESK_MAX_TOKENS', '-1'))
        self.last_metadata = {}
        self.last_thinking = None

    def reset_rng(self, seed: int | None = None) -> None:
        self._seed = self._initial_seed if seed is None else seed

    def generate(self, prompt: str) -> str:
        self.last_metadata = {}
        self.last_thinking = None
        sections = split_prompt(prompt)
        user = (f"### CONTEXT\n{sections['context']}\n"
                f"### TOOL RESULTS\n{sections['tool']}\n### USER\n{sections['user']}")
        body = {"model": self.model, "messages": [
                    {"role": "system", "content": sections['system']},
                    {"role": "user", "content": user}], "stream": False,
                "options": {"temperature": self.temperature, "seed": self._seed,
                            "num_predict": self.max_tokens}}
        req = urllib.request.Request(f"{_ollama_url()}/api/chat",
                                     data=json.dumps(body).encode("utf-8"),
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                response = json.load(r)
                self.last_metadata = {k: response.get(k) for k in
                                      ('done_reason', 'eval_count', 'prompt_eval_count',
                                       'total_duration', 'eval_duration')}
                self.last_thinking = response.get("message", {}).get("thinking") or None
                text = response.get("message", {}).get("content", "")
        except Exception as exc:                       # noqa: BLE001
            raise BackendError(f"{type(exc).__name__}: {exc}") from exc
        if not (text or "").strip():
            raise BackendError("empty model output")
        return text
