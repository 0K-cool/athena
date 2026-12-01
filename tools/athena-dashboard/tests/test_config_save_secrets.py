"""_save_config must never write env-resolved secrets back into athena-config.yaml.

The loader substitutes ${VAR:default} from the environment before parsing, so the
in-memory config holds live values (e.g. the Kali guard key under `op run`). The file
is tracked in git: persisting resolved values would publish the key on the next commit.
"""
import server

SECRET = "S3cretGuardKey" + "x" * 50

RAW = """athena:
  backends:
    kali_external:
      url: "${KALI_EXTERNAL_URL:http://localhost:5000}"
      api_key: "${KALI_EXTERNAL_API_KEY:}"
      enabled: true
  rag:
    type: "mcp-proxy"
    proxy_port: "${RAG_PROXY_PORT:8811}"
    index_path: "/data/index"
"""


def _setup(tmp_path, monkeypatch):
    p = tmp_path / "athena-config.yaml"
    p.write_text(RAW)
    monkeypatch.setenv("KALI_EXTERNAL_API_KEY", SECRET)
    monkeypatch.delenv("RAG_PROXY_PORT", raising=False)
    cfg = server._load_athena_config(p)["athena"]
    assert cfg["backends"]["kali_external"]["api_key"] == SECRET  # precondition: resolved
    return p, cfg


def test_save_does_not_persist_resolved_secret(tmp_path, monkeypatch):
    p, cfg = _setup(tmp_path, monkeypatch)
    cfg["rag"]["index_path"] = "/data/new-index"
    server._save_config(p, cfg)
    text = p.read_text()
    assert SECRET not in text
    assert "${KALI_EXTERNAL_API_KEY:}" in text


def test_save_persists_changed_values_and_keeps_unchanged_placeholders(tmp_path, monkeypatch):
    p, cfg = _setup(tmp_path, monkeypatch)
    cfg["rag"]["index_path"] = "/data/new-index"
    server._save_config(p, cfg)
    text = p.read_text()
    assert "${KALI_EXTERNAL_URL:http://localhost:5000}" in text
    assert "${RAG_PROXY_PORT:8811}" in text
    reloaded = server._load_athena_config(p)["athena"]
    assert reloaded["rag"]["index_path"] == "/data/new-index"
    assert reloaded["backends"]["kali_external"]["api_key"] == SECRET


def test_changed_placeholder_value_is_written(tmp_path, monkeypatch):
    p, cfg = _setup(tmp_path, monkeypatch)
    cfg["rag"]["proxy_port"] = 9999
    server._save_config(p, cfg)
    assert server._load_athena_config(p)["athena"]["rag"]["proxy_port"] == 9999


def test_unreadable_raw_refuses_to_write(tmp_path, monkeypatch):
    p, cfg = _setup(tmp_path, monkeypatch)
    p.write_text("athena: [unclosed\n")
    assert server._save_config(p, cfg) is False
    assert SECRET not in p.read_text()
