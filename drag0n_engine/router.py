"""L1 — Model router.

One place that decides which model answers, so the rest of drag0n never hard-codes
a provider. Built on LiteLLM, so the same code talks to Anthropic, OpenAI, or a
local Ollama/llama.cpp server.

Roles let you spend big models where it matters and cheap ones where it doesn't:
  planner   - plans the engagement, picks playbooks            (strong model)
  worker    - drives tools, reads output                        (mid model)
  verifier  - independently adjudicates a finding (L4)          (strong, different if possible)
  cheap     - dedup / false-positive prefilter                  (small/fast model)

Offline mode (--offline or DRAG0N_OFFLINE=1) pins every role to a local Ollama
model, so drag0n works air-gapped.

litellm is imported lazily so Phase 0 (scope + schema) runs with no LLM at all.
"""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass
class RouterConfig:
    offline: bool = False
    # Used when offline. Any model your Ollama server has pulled.
    offline_model: str = "ollama/llama3.1"
    # Base URL for an OpenAI-compatible server used when offline.
    # When set, drag0n points litellm at this base URL instead of OLLAMA_HOST.
    offline_api_base: str = ""
    # Used when online. Override per role with env vars below.
    planner: str = "anthropic/claude-sonnet-4-5"
    worker: str = "anthropic/claude-haiku-4-5"
    verifier: str = "anthropic/claude-sonnet-4-5"
    cheap: str = "anthropic/claude-haiku-4-5"
    operator: str = "anthropic/claude-haiku-4-5"

    @classmethod
    def from_env(cls) -> "RouterConfig":
        offline = os.getenv("DRAG0N_OFFLINE", "0") in ("1", "true", "True")
        return cls(
            offline=offline,
            offline_model=os.getenv("DRAG0N_OFFLINE_MODEL", "ollama/llama3.1"),
            offline_api_base=os.getenv("DRAG0N_OFFLINE_API_BASE", ""),
            planner=os.getenv("DRAG0N_MODEL_PLANNER", cls.planner),
            worker=os.getenv("DRAG0N_MODEL_WORKER", cls.worker),
            verifier=os.getenv("DRAG0N_MODEL_VERIFIER", cls.verifier),
            cheap=os.getenv("DRAG0N_MODEL_CHEAP", cls.cheap),
            operator=os.getenv("DRAG0N_MODEL_OPERATOR", cls.operator),
        )

    def model_for(self, role: str) -> str:
        if self.offline:
            return self.offline_model
        return getattr(self, role, self.worker)


def _strip_provider_prefix(model: str) -> str:
    """Strip a litellm provider prefix (e.g. "openai/", "ollama/") from a model name."""
    if "/" in model:
        return model.split("/", 1)[1]
    return model


# litellm provider prefix -> the API-key env var it needs. Used to fail fast
# (online) when a model is configured but its credential is missing, instead of
# letting every per-finding call error out and get silently filed as uncertain.
_PROVIDER_KEY_ENV = {
    "anthropic": "ANTHROPIC_API_KEY",
    "openai": "OPENAI_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
    "groq": "GROQ_API_KEY",
    "mistral": "MISTRAL_API_KEY",
    "gemini": "GEMINI_API_KEY",
    "cohere": "COHERE_API_KEY",
    "deepseek": "DEEPSEEK_API_KEY",
}


class Router:
    """Role-aware wrapper over litellm.completion with a soft spend cap."""

    def __init__(self, config: RouterConfig | None = None, spend_cap_usd: float = 10.0):
        self.config = config or RouterConfig.from_env()
        self.spend_cap_usd = spend_cap_usd
        self.spent_usd = 0.0

    def complete(self, role: str, messages: list[dict], **kw) -> str:
        if self.spent_usd >= self.spend_cap_usd:
            raise RuntimeError(
                f"Spend cap of ${self.spend_cap_usd:.2f} reached "
                f"(spent ${self.spent_usd:.4f}); stopping before this {role} call."
            )
        try:
            import litellm  # lazy: Phase 0 doesn't need it installed
        except ImportError as e:  # pragma: no cover
            raise RuntimeError(
                "litellm is not installed. Run `uv pip install litellm` "
                "(or `pip install drag0n[dev]`) to use the model router."
            ) from e

        model = self.config.model_for(role)
        if self.config.offline:
            kw.setdefault(
                "api_base",
                self.config.offline_api_base or os.getenv("OLLAMA_HOST", "http://localhost:11434"),
            )
            # Local/Llama.cpp servers don't need a real API key, but litellm
            # requires one to be set for OpenAI-compatible endpoints.
            kw.setdefault("api_key", "dummy")

        resp = litellm.completion(model=model, messages=messages, **kw)
        try:
            self.spent_usd += float(resp._hidden_params.get("response_cost") or 0.0)
        except Exception:
            pass  # local models report no cost; that's fine
        return resp.choices[0].message.content or ""

    def check_model(self, role: str = "operator") -> tuple[bool, str]:
        """Return ``(ok, reason)`` for the model used by ``role``.

        Offline: verify the local model endpoint is reachable, so we never
        silently fall back to a cloud provider.

        * When ``DRAG0N_OFFLINE_API_BASE`` is set, treat the base as an
          OpenAI-compatible endpoint and probe ``GET {api_base}/models``; HTTP
          200 with at least one model listed means reachable. Do not label this
          "Ollama". A prefix-stripped configured name that is absent from the
          listed models is a warning only (single-model servers ignore the
          requested name); it never blocks.
        * Otherwise probe the Ollama ``/api/tags`` endpoint and check the
          configured model is pulled.
        Online: we cannot probe reachability without spending (and possibly
        leaking) a call, so report the configured model as assumed-reachable.
        """
        model = self.config.model_for(role)
        if self.config.offline:
            import json as _json
            import urllib.error
            import urllib.request

            api_base = (
                self.config.offline_api_base
                or os.getenv("OLLAMA_HOST", "http://localhost:11434")
            )
            is_openai_compat = bool(self.config.offline_api_base)
            try:
                if is_openai_compat:
                    url = f"{api_base}/models"
                else:
                    url = f"{api_base}/api/tags"
                with urllib.request.urlopen(url, timeout=5) as resp:
                    if resp.status != 200:
                        return False, (
                            f"offline model endpoint at {api_base} returned HTTP "
                            f"{resp.status}"
                        )
                    tags = _json.loads(resp.read())
            except (urllib.error.HTTPError, urllib.error.URLError, OSError) as exc:
                label = "model endpoint" if is_openai_compat else "Ollama"
                return False, (
                    f"offline mode but {label} at {api_base} is not reachable: {exc}"
                )
            except Exception as exc:  # pragma: no cover - defensive
                label = "model endpoint" if is_openai_compat else "Ollama"
                return False, f"could not query {label} at {api_base}: {exc}"
            models_list = tags.get("models") or tags.get("data") or []
            models = [m.get("id") or m.get("name", "") for m in models_list]
            plain = _strip_provider_prefix(model)
            if not models:
                return False, (
                    f"offline model endpoint at {api_base} returned no models; "
                    "refusing to fall back to a cloud provider"
                )
            if is_openai_compat:
                # OpenAI-compatible servers ignore the requested model name; any
                # listed model means the endpoint works. A name mismatch is a
                # warning, not a block.
                if any(plain == m or plain == m.split(":")[0] for m in models):
                    return True, f"offline model {plain} installed"
                return True, (
                    f"offline endpoint reachable ({len(models)} model(s)); "
                    f"model {plain} not listed (warning only, not blocking)"
                )
            if any(plain == m or plain == m.split(":")[0] for m in models):
                return True, f"offline model {plain} installed"
            return False, (
                f"offline model {plain} not pulled (run: ollama pull {plain}); "
                "refusing to fall back to a cloud provider"
            )
        # Online: we can't probe reachability without spending a call, but we
        # CAN fail fast when the provider's API key is missing — otherwise every
        # per-finding call errors out and gets silently filed as "uncertain".
        provider = model.split("/", 1)[0] if "/" in model else ""
        env = _PROVIDER_KEY_ENV.get(provider)
        if env and not os.getenv(env):
            return False, (
                f"online model {model} needs {env}, but it is not set; set the "
                f"key, or run offline (DRAG0N_OFFLINE=1 with a local model)"
            )
        return True, f"online model {model} (reachability not probed without a call)"
