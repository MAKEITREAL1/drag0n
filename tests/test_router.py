"""Router configuration tests."""

from drag0n_engine.router import RouterConfig


def test_offline_api_base_from_env(monkeypatch):
    monkeypatch.setenv("DRAG0N_OFFLINE", "1")
    monkeypatch.setenv("DRAG0N_OFFLINE_API_BASE", "http://127.0.0.1:8080/v1")
    monkeypatch.setenv("DRAG0N_OFFLINE_MODEL", "qwen2.5-coder")
    cfg = RouterConfig.from_env()
    assert cfg.offline_api_base == "http://127.0.0.1:8080/v1"
    assert cfg.offline_model == "qwen2.5-coder"


def test_offline_api_base_defaults_empty(monkeypatch):
    monkeypatch.delenv("DRAG0N_OFFLINE_API_BASE", raising=False)
    monkeypatch.setenv("DRAG0N_OFFLINE", "1")
    cfg = RouterConfig.from_env()
    assert cfg.offline_api_base == ""
    assert cfg.offline_model == "ollama/llama3.1"  # default unchanged


def test_offline_model_normalization(monkeypatch):
    monkeypatch.setenv("DRAG0N_OFFLINE", "1")
    monkeypatch.setenv("DRAG0N_OFFLINE_MODEL", "ollama/qwen2.5-coder:7b-instruct")
    cfg = RouterConfig.from_env()
    assert cfg.offline_model == "ollama/qwen2.5-coder:7b-instruct"
    # cli.py strips the "ollama/" prefix when matching; router keeps as-is

def test_check_model_online_missing_key(monkeypatch):
    """Online: a configured provider model with no API key must FAIL the
    preflight, not be assumed reachable (prevents the silent-verify bug)."""
    from drag0n_engine.router import Router
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    r = Router(config=RouterConfig(offline=False, verifier="anthropic/claude-sonnet-4-5"))
    ok, why = r.check_model("verifier")
    assert ok is False
    assert "ANTHROPIC_API_KEY" in why


def test_check_model_online_key_present(monkeypatch):
    from drag0n_engine.router import Router
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    r = Router(config=RouterConfig(offline=False, verifier="anthropic/claude-sonnet-4-5"))
    ok, why = r.check_model("verifier")
    assert ok is True


def test_check_model_online_unknown_provider_assumed_ok(monkeypatch):
    """A provider drag0n doesn't know the key env for isn't blocked."""
    from drag0n_engine.router import Router
    r = Router(config=RouterConfig(offline=False, verifier="someprovider/model-x"))
    ok, why = r.check_model("verifier")
    assert ok is True
