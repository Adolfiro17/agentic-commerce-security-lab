"""Optional real-model backends for live mode. Nothing here runs unless you ask for it.

Standard library only (urllib), so no new dependency. Two backends:

    ollama   a local model at http://localhost:11434 (no key, nothing leaves your machine)
    openai   the OpenAI chat completions API; the key is read from OPENAI_API_KEY and from nowhere else

The key is never printed, logged, written to a file or placed in an error message.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

BACKENDS = ("ollama", "openai")
DEFAULT_MODELS = {"ollama": "mistral", "openai": "gpt-4o-mini"}
TIMEOUT = 120


class LLMError(RuntimeError):
    """A backend problem, worded so it can be shown without leaking a credential."""


def _post(url: str, body: dict, headers: dict | None = None) -> dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:        # nosec: fixed, documented hosts
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        raise LLMError(f"the model service answered HTTP {e.code}") from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise LLMError("could not reach the model service") from None
    except ValueError:
        raise LLMError("the model service returned something that is not JSON") from None


class ChatModel:
    """One call: system prompt and user message in, the model's text out."""

    name = "model"

    def complete(self, system: str, user: str) -> str:            # pragma: no cover - interface
        raise NotImplementedError


class OllamaModel(ChatModel):
    def __init__(self, model: str | None = None, host: str | None = None, temperature: float | None = None) -> None:
        self.model = model or DEFAULT_MODELS["ollama"]
        self.host = (host or os.environ.get("OLLAMA_HOST") or "http://localhost:11434").rstrip("/")
        self.temperature = temperature
        self.name = f"ollama:{self.model}"

    def complete(self, system: str, user: str) -> str:
        body = {"model": self.model, "stream": False, "format": "json",
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
        if self.temperature is not None:
            body["options"] = {"temperature": self.temperature}
        data = _post(f"{self.host}/api/chat", body)
        try:
            return data["message"]["content"]
        except (KeyError, TypeError):
            raise LLMError("unexpected reply shape from Ollama") from None


class OpenAIModel(ChatModel):
    URL = "https://api.openai.com/v1/chat/completions"

    def __init__(self, model: str | None = None, temperature: float | None = None) -> None:
        key = os.environ.get("OPENAI_API_KEY", "")
        if not key:
            raise LLMError("OPENAI_API_KEY is not set. Export it in your shell for this session; "
                           "do not paste it into a file or into chat.")
        self._key = key
        self.model = model or DEFAULT_MODELS["openai"]
        self.temperature = temperature
        self.name = f"openai:{self.model}"

    def complete(self, system: str, user: str) -> str:
        body = {"model": self.model, "response_format": {"type": "json_object"},
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
        if self.temperature is not None:                           # some models reject this, so it is opt-in
            body["temperature"] = self.temperature
        data = _post(self.URL, body, {"Authorization": f"Bearer {self._key}"})
        try:
            return data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError):
            raise LLMError("unexpected reply shape from OpenAI") from None


def make_model(backend: str, model: str | None = None, temperature: float | None = None) -> ChatModel:
    if backend == "ollama":
        return OllamaModel(model, temperature=temperature)
    if backend == "openai":
        return OpenAIModel(model, temperature=temperature)
    raise LLMError(f"unknown backend '{backend}'. Choose one of: {', '.join(BACKENDS)}")
