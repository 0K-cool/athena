"""athena-approve: headless HITL approval CLI.

Unit: agent-written text is sanitized before it reaches the terminal; the operator
token travels only in the Authorization header. E2E: the real dashboard app runs
in-process in phase1; the CLI lists and resolves an approval the way an operator
would, and the agent token cannot be used to resolve.
"""
import importlib.machinery
import importlib.util
import socket
import threading
import time
from pathlib import Path

import pytest

CLI_PATH = Path(__file__).resolve().parents[1] / "bin" / "athena-approve"


def _load_cli():
    loader = importlib.machinery.SourceFileLoader("athena_approve", str(CLI_PATH))
    spec = importlib.util.spec_from_loader("athena_approve", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


# ── unit ──

def test_clean_strips_terminal_control_sequences():
    cli = _load_cli()
    evil = "nmap scan\x1b[2K\x1b[1A\rrm -rf / \x07\x1b]0;title\x07 ok"
    out = cli.clean(evil)
    assert "\x1b" not in out and "\r" not in out and "\x07" not in out
    assert "nmap scan" in out and "ok" in out


def test_clean_handles_none_and_truncates():
    cli = _load_cli()
    assert cli.clean(None) == ""
    assert len(cli.clean("a" * 5000, limit=200)) <= 201


def test_env_token_takes_precedence_over_1password(monkeypatch):
    cli = _load_cli()
    monkeypatch.setenv("ATHENA_OPERATOR_TOKEN", "from-env")
    monkeypatch.setattr(cli, "_op_read", lambda ref: pytest.fail("should not call op"))
    assert cli.operator_token() == "from-env"


def test_resolve_request_keeps_token_out_of_url():
    cli = _load_cli()
    req = cli.build_resolve_request("http://127.0.0.1:1", "abc123", True, "ok go", "tok-secret")
    assert "tok-secret" not in req.full_url
    assert req.get_header("Authorization") == "Bearer tok-secret"
    assert req.get_method() == "POST"
    assert "approved=true" in req.full_url and "/api/approvals/abc123/resolve" in req.full_url


def test_resolve_request_rejects_path_injection_in_id():
    cli = _load_cli()
    with pytest.raises(ValueError):
        cli.build_resolve_request("http://127.0.0.1:1", "../engagements/x", True, "", "t")


# ── e2e against the real app ──

def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture
def live_server(monkeypatch):
    import uvicorn
    import auth
    # A real uvicorn run executes app startup, which reloads auth from the env and
    # fails closed without tokens: provide them the way start.sh does.
    monkeypatch.setenv("ATHENA_AUTH_MODE", "phase1")
    monkeypatch.setenv("ATHENA_OPERATOR_TOKEN", "op-e2e")
    monkeypatch.setenv("ATHENA_AGENT_TOKEN", "ag-e2e")
    auth.set_auth_config_for_test("phase1", operator_token="op-e2e", agent_token="ag-e2e")
    from server import app, state
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    state.approval_requests.clear()
    try:
        yield f"http://127.0.0.1:{port}", state
    finally:
        server.should_exit = True
        t.join(timeout=5)
        state.approval_requests.clear()
        auth.set_auth_config_for_test("off")


def _create_approval(base, action="Run SQLMap"):
    import json
    import urllib.request
    req = urllib.request.Request(
        base + "/api/approvals", method="POST",
        data=json.dumps({"agent": "EX", "action": action, "description": "SQLi check",
                         "risk_level": "high", "target": "10.0.0.5"}).encode(),
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.loads(r.read())["approval_id"]


def test_e2e_list_and_approve(live_server):
    base, state = live_server
    cli = _load_cli()
    aid = _create_approval(base)
    pending = cli.list_pending(base)
    assert [p["id"] for p in pending] == [aid]
    cli.resolve(base, aid, True, "approved in test", "op-e2e")
    assert state.approval_requests[aid].status.value == "approved"
    assert cli.list_pending(base) == []


def test_e2e_reject(live_server):
    base, state = live_server
    cli = _load_cli()
    aid = _create_approval(base)
    cli.resolve(base, aid, False, "out of scope", "op-e2e")
    assert state.approval_requests[aid].status.value == "rejected"


def test_e2e_agent_token_cannot_resolve(live_server):
    base, state = live_server
    cli = _load_cli()
    aid = _create_approval(base)
    with pytest.raises(cli.ApproveError) as e:
        cli.resolve(base, aid, True, "", "ag-e2e")
    assert "403" in str(e.value)
    assert state.approval_requests[aid].status.value == "pending"


def test_e2e_wrong_token_is_a_clear_error(live_server):
    base, _ = live_server
    cli = _load_cli()
    aid = _create_approval(base)
    with pytest.raises(cli.ApproveError) as e:
        cli.resolve(base, aid, True, "", "nope")
    assert "401" in str(e.value)


class _StopWatch(Exception):
    pass


def _run_watch_once(cli, base, monkeypatch, answers):
    """Drive the real watch loop for one poll cycle with scripted keypresses."""
    it = iter(answers)
    monkeypatch.setattr("builtins.input", lambda prompt="": next(it))
    monkeypatch.setattr(cli, "notify", lambda a: None)
    monkeypatch.setattr(cli.time, "sleep", lambda s: (_ for _ in ()).throw(_StopWatch()))
    with pytest.raises(_StopWatch):
        cli.watch(base, 5)


def test_e2e_watch_approves_on_keypress(live_server, monkeypatch, capsys):
    base, state = live_server
    cli = _load_cli()
    monkeypatch.setenv("ATHENA_OPERATOR_TOKEN", "op-e2e")
    aid = _create_approval(base, action="Run Hydra \x1b[2Kssh")
    _run_watch_once(cli, base, monkeypatch, ["a", "looks in scope"])
    assert state.approval_requests[aid].status.value == "approved"
    out = capsys.readouterr().out
    assert "\x1b" not in out and "Run Hydra" in out and "approved" in out


def test_e2e_watch_reject_requires_reason(live_server, monkeypatch):
    base, state = live_server
    cli = _load_cli()
    monkeypatch.setenv("ATHENA_OPERATOR_TOKEN", "op-e2e")
    aid = _create_approval(base)
    _run_watch_once(cli, base, monkeypatch, ["r", "", "r", "not in RoE"])
    assert state.approval_requests[aid].status.value == "rejected"


def test_e2e_watch_skip_leaves_pending(live_server, monkeypatch):
    base, state = live_server
    cli = _load_cli()
    aid = _create_approval(base)
    _run_watch_once(cli, base, monkeypatch, ["s"])
    assert state.approval_requests[aid].status.value == "pending"
