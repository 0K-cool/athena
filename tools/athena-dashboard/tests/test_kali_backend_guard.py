"""Tests for the Kali backend auth guard and the dashboard's key plumbing.

Stdlib only: CI installs neither Flask nor the Kali server, so the guard is WSGI
middleware and the launcher is exercised against a stand-in kali_server module.
"""
import importlib.util
import io
import json
import os
import re
import sys
import types
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
GUARD_DIR = REPO / "tools" / "kali-backend-guard"
DASH_DIR = REPO / "tools" / "athena-dashboard"

GOOD_KEY = "k" * 40


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def guard():
    return _load("kali_backend_guard", GUARD_DIR / "guard.py")


class _Inner:
    """Minimal WSGI app that records whether it was reached."""

    def __init__(self):
        self.called = False

    def __call__(self, environ, start_response):
        self.called = True
        start_response("200 OK", [("Content-Type", "text/plain")])
        return [b"inner"]


def _call(app, path="/api/command", key=None):
    environ = {
        "REQUEST_METHOD": "POST",
        "PATH_INFO": path,
        "wsgi.input": io.BytesIO(b""),
    }
    if key is not None:
        environ["HTTP_X_API_KEY"] = key
    seen = {}

    def start_response(status, headers, exc_info=None):
        seen["status"] = status
        seen["headers"] = dict(headers)

    body = b"".join(app(environ, start_response))
    return seen["status"], seen["headers"], body


# ------------------------------------------------------------------ KeyGuard


def test_missing_key_is_rejected_before_inner_app(guard):
    inner = _Inner()
    status, headers, _ = _call(guard.KeyGuard(inner, GOOD_KEY))
    assert status.startswith("401")
    assert headers["Content-Type"] == "application/json"
    assert not inner.called


def test_wrong_key_is_rejected(guard):
    inner = _Inner()
    status, _, _ = _call(guard.KeyGuard(inner, GOOD_KEY), key="x" * 40)
    assert status.startswith("401")
    assert not inner.called


def test_wrong_length_key_is_rejected(guard):
    inner = _Inner()
    status, _, _ = _call(guard.KeyGuard(inner, GOOD_KEY), key=GOOD_KEY + "k")
    assert status.startswith("401")
    assert not inner.called


def test_correct_key_reaches_inner_app_unchanged(guard):
    inner = _Inner()
    status, _, body = _call(guard.KeyGuard(inner, GOOD_KEY), key=GOOD_KEY)
    assert status == "200 OK"
    assert body == b"inner"
    assert inner.called


@pytest.mark.parametrize("path", ["/health", "/does-not-exist", "/", "/api/tools/screenshot"])
def test_no_path_is_exempt(guard, path):
    inner = _Inner()
    status, _, _ = _call(guard.KeyGuard(inner, GOOD_KEY), path=path)
    assert status.startswith("401")
    assert not inner.called


def test_rejection_body_does_not_echo_the_supplied_key(guard):
    supplied = "attacker-supplied-value-" + "z" * 20
    _, _, body = _call(guard.KeyGuard(_Inner(), GOOD_KEY), key=supplied)
    assert supplied.encode() not in body
    assert json.loads(body) == {"error": "unauthorized"}


def test_comparison_is_constant_time(guard, monkeypatch):
    calls = []
    real = guard.hmac.compare_digest

    def spy(a, b):
        calls.append((a, b))
        return real(a, b)

    monkeypatch.setattr(guard.hmac, "compare_digest", spy)
    _call(guard.KeyGuard(_Inner(), GOOD_KEY), key="x" * 40)
    assert calls, "key comparison must go through hmac.compare_digest"


def test_guard_refuses_a_weak_key_at_construction(guard):
    with pytest.raises(ValueError):
        guard.KeyGuard(_Inner(), "short")


# ------------------------------------------------------------------ load_key


def test_load_key_missing_file_exits(guard, tmp_path):
    with pytest.raises(SystemExit) as e:
        guard.load_key(tmp_path / "absent")
    assert e.value.code != 0


def test_load_key_short_key_exits(guard, tmp_path):
    p = tmp_path / "k"
    p.write_text("a" * 31)
    with pytest.raises(SystemExit) as e:
        guard.load_key(p)
    assert e.value.code != 0


def test_load_key_control_characters_exit(guard, tmp_path):
    p = tmp_path / "k"
    p.write_text("a" * 20 + "\x00" + "a" * 20)
    with pytest.raises(SystemExit):
        guard.load_key(p)


def test_load_key_strips_trailing_newline(guard, tmp_path):
    p = tmp_path / "k"
    p.write_text(GOOD_KEY + "\n")
    assert guard.load_key(p) == GOOD_KEY


def test_load_key_error_does_not_print_the_key(guard, tmp_path, capsys):
    p = tmp_path / "k"
    secret = "s3cr3t-short"
    p.write_text(secret)
    with pytest.raises(SystemExit):
        guard.load_key(p)
    out = capsys.readouterr()
    assert secret not in out.out + out.err


# ------------------------------------------------------------------ launcher


@pytest.fixture
def fake_server(tmp_path, monkeypatch):
    """A stand-in kali_server.py: module-level app, API_PORT, DEBUG_MODE=True."""
    server_dir = tmp_path / "server"
    server_dir.mkdir()
    (server_dir / "kali_server.py").write_text(
        "import os\n"
        "API_PORT = 5123\n"
        "DEBUG_MODE = True\n"
        "SEEN_ENV = dict(os.environ)\n"
        "class _App:\n"
        "    def __init__(self):\n"
        "        self.wsgi_app = lambda environ, start_response: [b'inner']\n"
        "        self.run_kwargs = None\n"
        "    def run(self, **kw):\n"
        "        self.run_kwargs = kw\n"
        "app = _App()\n"
    )
    cred_dir = tmp_path / "creds"
    cred_dir.mkdir()
    (cred_dir / "kali-api-key").write_text(GOOD_KEY + "\n")
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(cred_dir))
    monkeypatch.setenv("ATHENA_KALI_API_KEY", GOOD_KEY)  # legacy env form must be scrubbed
    monkeypatch.delitem(sys.modules, "kali_server", raising=False)
    # main() chdirs and prepends sys.path, as it must under systemd; undo both here.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "path", list(sys.path))
    yield server_dir
    sys.modules.pop("kali_server", None)


def test_main_wraps_app_and_forces_debug_off(guard, fake_server):
    srv = guard.main(["--server-dir", str(fake_server)])
    assert isinstance(srv.app.wsgi_app, guard.KeyGuard)
    assert srv.app.run_kwargs["debug"] is False
    assert srv.app.run_kwargs["port"] == 5123
    assert srv.app.run_kwargs["host"] == "0.0.0.0"


def test_main_honours_bind(guard, fake_server):
    srv = guard.main(["--server-dir", str(fake_server), "--bind", "10.0.0.5"])
    assert srv.app.run_kwargs["host"] == "10.0.0.5"


def test_main_scrubs_key_from_environment_before_import(guard, fake_server):
    srv = guard.main(["--server-dir", str(fake_server)])
    assert GOOD_KEY not in srv.SEEN_ENV.values()
    assert GOOD_KEY not in os.environ.values()
    assert "CREDENTIALS_DIRECTORY" not in os.environ


def test_main_exits_before_import_when_key_missing(guard, fake_server, tmp_path, monkeypatch):
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path / "empty"))
    with pytest.raises(SystemExit):
        guard.main(["--server-dir", str(fake_server)])
    assert "kali_server" not in sys.modules


def test_main_exits_without_credentials_directory(guard, fake_server, monkeypatch):
    monkeypatch.delenv("CREDENTIALS_DIRECTORY")
    with pytest.raises(SystemExit):
        guard.main(["--server-dir", str(fake_server)])
    assert "kali_server" not in sys.modules


# ------------------------------------------------------------------ firewall template


def test_nft_template_shape():
    text = (GUARD_DIR / "guard.nft.in").read_text()
    assert "table inet athena_kali_guard" in text
    assert "@ALLOW_SRC@" in text
    lo = text.index('iif "lo" accept')
    drop = text.index("counter drop")
    assert lo < drop, "loopback must be accepted before the drop rule"
    ports = re.search(r"define GUARDED_PORTS = \{([^}]*)\}", text)
    assert ports, "guarded ports must be defined once"
    port_set = {p.strip() for p in ports.group(1).split(",")}
    assert port_set == {"5000", "7474", "7687", "3389"}
    assert "22" not in port_set, "ssh must never be filtered (lockout safety)"
    assert "policy accept" in text, "only the guarded ports are filtered"


# ------------------------------------------------------------------ dashboard key plumbing


@pytest.fixture
def kali_client_mod(monkeypatch):
    for var in ("KALI_EXTERNAL_API_KEY", "KALI_INTERNAL_API_KEY", "KALI_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.syspath_prepend(str(DASH_DIR))
    sys.modules.pop("kali_client", None)
    import kali_client
    return kali_client


def test_external_backend_sends_its_key(kali_client_mod, monkeypatch):
    monkeypatch.setenv("KALI_EXTERNAL_API_KEY", "ext-key")
    c = kali_client_mod.KaliClient.from_env()
    assert c.backends["external"].headers()["X-API-Key"] == "ext-key"


def test_internal_backend_prefers_its_own_key(kali_client_mod, monkeypatch):
    monkeypatch.setenv("KALI_INTERNAL_API_KEY", "int-key")
    monkeypatch.setenv("KALI_API_KEY", "legacy-key")
    c = kali_client_mod.KaliClient.from_env()
    assert c.backends["internal"].headers()["X-API-Key"] == "int-key"


def test_internal_backend_falls_back_to_legacy_key(kali_client_mod, monkeypatch):
    monkeypatch.setenv("KALI_API_KEY", "legacy-key")
    c = kali_client_mod.KaliClient.from_env()
    assert c.backends["internal"].headers()["X-API-Key"] == "legacy-key"


def test_backend_keys_do_not_cross(kali_client_mod, monkeypatch):
    monkeypatch.setenv("KALI_INTERNAL_API_KEY", "int-key")
    c = kali_client_mod.KaliClient.from_env()
    assert "X-API-Key" not in c.backends["external"].headers()


def test_every_inline_backend_post_sends_the_key():
    src = (DASH_DIR / "server.py").read_text()
    calls = [m.start() for m in re.finditer(r"client\.(post|get)\(\s*f\"\{backend\.base_url\}", src)]
    assert calls, "expected inline backend calls in server.py"
    for start in calls:
        window = src[start:start + 400]
        call = window[: window.index(")\n") + 1] if ")\n" in window else window
        assert "headers=backend.headers()" in call, src[start:start + 200]


def test_per_backend_keys_are_not_writable_through_settings_api():
    """The per-backend keys come from 1Password at launch. The settings API writes
    plaintext .env and has no auth yet, so it must not accept them."""
    src = (DASH_DIR / "server.py").read_text()
    for name in ("_PUBLIC_KEYS", "_SECRET_KEYS"):
        block = re.search(name + r" = \{(.*?)\}", src, re.S).group(1)
        for key in ("KALI_EXTERNAL_API_KEY", "KALI_INTERNAL_API_KEY"):
            assert f'"{key}"' not in block


def test_every_backend_call_in_server_py_sends_headers_ast():
    """AST check, so a reformatted call or a new HTTP verb cannot slip past a regex."""
    import ast

    tree = ast.parse((DASH_DIR / "server.py").read_text())
    found = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        if node.func.attr not in {"get", "post", "put", "patch", "delete", "request", "stream"}:
            continue
        if not node.args or not isinstance(node.args[0], ast.JoinedStr):
            continue
        uses_base_url = any(
            isinstance(v, ast.FormattedValue)
            and isinstance(v.value, ast.Attribute)
            and v.value.attr == "base_url"
            for v in node.args[0].values
        )
        if not uses_base_url:
            continue
        found.append(node.lineno)
        kw = {k.arg: k.value for k in node.keywords}
        assert "headers" in kw, f"server.py:{node.lineno} calls a Kali backend without headers"
        assert ast.unparse(kw["headers"]).endswith(".headers()"), f"server.py:{node.lineno}"
    assert found, "expected at least one inline backend call in server.py"


# ------------------------------------------------------------------ health_check (M2)


def _health(kali_client_mod, status, body=None):
    import asyncio

    import httpx

    def handler(request):
        return httpx.Response(status, json=body if body is not None else {"status": "ok"})

    c = kali_client_mod.KaliClient.from_env()
    c._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def run():
        try:
            return await c.health_check("external"), c.backends["external"]
        finally:
            await c.close()

    return asyncio.run(run())


def test_health_check_401_is_unavailable_with_key_hint(kali_client_mod):
    result, backend = _health(kali_client_mod, 401, {"error": "unauthorized"})
    assert result["available"] is False
    assert backend.available is False
    assert "unauthorized" in result["error"]
    assert "KALI_EXTERNAL_API_KEY" in result["error"]


def test_health_check_internal_401_names_internal_key(kali_client_mod):
    import asyncio

    import httpx

    c = kali_client_mod.KaliClient.from_env()
    c._client = httpx.AsyncClient(transport=httpx.MockTransport(
        lambda r: httpx.Response(401, json={"error": "unauthorized"})))
    result = asyncio.run(c.health_check("internal"))
    assert result["available"] is False
    assert "KALI_INTERNAL_API_KEY" in result["error"]


def test_health_check_server_error_is_unavailable(kali_client_mod):
    result, backend = _health(kali_client_mod, 500, {"error": "boom"})
    assert result["available"] is False
    assert backend.available is False
    assert "500" in result["error"]


def test_health_check_200_is_available(kali_client_mod):
    result, backend = _health(kali_client_mod, 200, {"status": "healthy", "tools_status": {"nmap": True}})
    assert result["available"] is True
    assert backend.available is True
    assert result["tools_status"] == {"nmap_scan": True}


# ------------------------------------------------------------------ KeyGuard over a real socket


def test_keyguard_over_real_http(guard, monkeypatch):
    """Real HTTP parsing (wsgiref): the X-API-Key header reaches the guard as HTTP_X_API_KEY."""
    import socket
    import threading
    import urllib.error
    import urllib.request
    from wsgiref.simple_server import WSGIRequestHandler, make_server

    class Quiet(WSGIRequestHandler):
        def log_message(self, *a):
            pass

    # wsgiref resolves its own name at bind; skip the reverse-DNS wait.
    monkeypatch.setattr(socket, "getfqdn", lambda name="": "localhost")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    inner = _Inner()
    httpd = make_server("127.0.0.1", 0, guard.KeyGuard(inner, GOOD_KEY), handler_class=Quiet)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    url = f"http://127.0.0.1:{httpd.server_port}/health"
    try:
        with pytest.raises(urllib.error.HTTPError) as e:
            opener.open(url, timeout=5)
        assert e.value.code == 401
        assert not inner.called
        req = urllib.request.Request(url, headers={"X-API-Key": GOOD_KEY})
        with opener.open(req, timeout=5) as resp:
            assert resp.status == 200 and resp.read() == b"inner"
    finally:
        httpd.shutdown()
        httpd.server_close()


# ------------------------------------------------------------------ install.sh rendering (L2, L3, L8, M4, L1)

import shutil
import subprocess

BASH = shutil.which("bash")


def _render(tmp_path, *args):
    out = tmp_path / "render"
    proc = subprocess.run(
        [BASH, str(GUARD_DIR / "install.sh"), "--render-to", str(out), *args],
        capture_output=True, text=True, timeout=30,
    )
    return proc, out


def test_render_does_not_need_root_and_fills_allow_list(tmp_path):
    proc, out = _render(tmp_path, "--allow-src", "192.0.2.10", "--allow-src", "198.51.100.0/24")
    assert proc.returncode == 0, proc.stderr
    nft = (out / "guard.nft").read_text()
    assert "@ALLOW_SRC@" not in nft
    assert "elements = { 192.0.2.10, 198.51.100.0/24 }" in nft


def test_rendered_nft_has_a_drop_counter_per_guarded_port(tmp_path):
    proc, out = _render(tmp_path, "--allow-src", "192.0.2.10")
    assert proc.returncode == 0, proc.stderr
    nft = (out / "guard.nft").read_text()
    lo = nft.index('iif "lo" accept')
    for port in (5000, 7474, 7687, 3389):
        m = re.search(rf"tcp dport {port} counter drop", nft)
        assert m, f"port {port} needs its own drop counter"
        assert lo < m.start()
    assert not re.search(r"dport[^\n]*\b22\b", nft), "ssh must never be filtered"


@pytest.mark.parametrize("bad", [
    "0.0.0.0/0", "10.0.0.0/8", "192.168.0.0/16", "192.0.2.0/23", "300.1.1.1",
    "192.0.2.10/33", "0.0.0.0", "192.0.2.1/", "192.0.2.1; flush ruleset", "",
])
def test_render_rejects_broad_or_malformed_sources(tmp_path, bad):
    proc, out = _render(tmp_path, "--allow-src", bad)
    assert proc.returncode != 0
    assert not (out / "guard.nft").exists()


def test_render_requires_an_allow_src(tmp_path):
    proc, _ = _render(tmp_path)
    assert proc.returncode != 0


def test_rendered_server_dropin_fails_closed_without_the_table(tmp_path):
    proc, out = _render(tmp_path, "--allow-src", "192.0.2.10")
    assert proc.returncode == 0, proc.stderr
    dropin = (out / "kali_server.conf").read_text()
    assert "Requires=athena-kali-guard-fw.service" in dropin
    assert "ExecStartPre=/usr/sbin/nft list table inet athena_kali_guard" in dropin
    assert "LoadCredential=kali-api-key:/etc/athena-kali/api-key" in dropin
    assert "--bind 0.0.0.0" in dropin


@pytest.mark.parametrize("unit", ["neo4j", "xrdp"])
def test_rendered_dropins_bind_neo4j_and_xrdp_to_the_firewall(tmp_path, unit):
    proc, out = _render(tmp_path, "--allow-src", "192.0.2.10")
    assert proc.returncode == 0, proc.stderr
    dropin = (out / f"{unit}.conf").read_text()
    assert "Requires=athena-kali-guard-fw.service" in dropin
    assert "After=athena-kali-guard-fw.service" in dropin


def test_render_honours_bind(tmp_path):
    proc, out = _render(tmp_path, "--allow-src", "192.0.2.10", "--bind", "192.0.2.50")
    assert proc.returncode == 0, proc.stderr
    assert "--bind 192.0.2.50" in (out / "kali_server.conf").read_text()
    assert (out / "probe-host").read_text().strip() == "192.0.2.50"


def test_render_probe_host_is_loopback_for_wildcard_bind(tmp_path):
    proc, out = _render(tmp_path, "--allow-src", "192.0.2.10")
    assert (out / "probe-host").read_text().strip() == "127.0.0.1"


def test_install_validates_the_key_with_the_launchers_own_loader():
    text = (GUARD_DIR / "install.sh").read_text()
    assert "load_key" in text, "install.sh must validate the key with guard.load_key (L4)"


# ------------------------------------------------------------------ systemd units (M4)


def test_fw_unit_orders_after_ruleset_flushers():
    text = (GUARD_DIR / "athena-kali-guard-fw.service").read_text()
    after = " ".join(l.split("=", 1)[1] for l in text.splitlines() if l.startswith("After="))
    for unit in ("nftables.service", "ufw.service", "firewalld.service"):
        assert unit in after


def test_table_watchdog_reloads_a_flushed_table_only_when_fw_is_active():
    svc = (GUARD_DIR / "athena-kali-guard-check.service").read_text()
    timer = (GUARD_DIR / "athena-kali-guard-check.timer").read_text()
    assert "systemctl is-active --quiet athena-kali-guard-fw" in svc
    assert "nft list table inet athena_kali_guard" in svc
    assert "nft -f /etc/athena-kali/guard.nft" in svc
    assert "OnUnitActiveSec=" in timer
    assert "WantedBy=timers.target" in timer


# ------------------------------------------------------------------ verify.sh (M1, M6, L2, L6)


VERIFY = (GUARD_DIR / "verify.sh").read_text() if (GUARD_DIR / "verify.sh").exists() else ""


def test_verify_reads_key_contents_only_inside_the_printf_builtin():
    """The key may leave the file only via `printf` (a builtin, never argv) into curl's stdin."""
    uses = [l.strip() for l in VERIFY.splitlines() if re.search(r'<\s*"\$KEY_FILE"', l)]
    assert uses, "expected the key to be read somewhere"
    for line in uses:
        assert line.startswith("good_header()") and "printf" in line, line


def test_verify_leak_check_uses_pattern_file():
    assert 'grep -qFf "$KEY_FILE"' in VERIFY


def test_verify_env_check_requires_real_env_output():
    assert "PATH=" in VERIFY


def test_verify_probes_every_guarded_port_and_ipv6():
    for port in ("5000", "7474", "7687", "3389"):
        assert re.search(rf"for port in [^\n]*\b{port}\b", VERIFY), port
    assert "2001:db8" in VERIFY, "an IPv6 source must be probed too"


def test_verify_probes_the_bound_address():
    assert "--bind" in VERIFY


def test_per_port_drop_rules_match_guarded_ports():
    text = (GUARD_DIR / "guard.nft.in").read_text()
    defined = {p.strip() for p in re.search(r"GUARDED_PORTS = \{([^}]*)\}", text).group(1).split(",")}
    dropped = set(re.findall(r"tcp dport (\d+) counter drop", text))
    assert dropped == defined


def test_mcp_example_uses_substitution_for_both_kali_backends():
    cfg = json.loads((REPO / ".mcp.json.example").read_text())["mcpServers"]
    assert cfg["kali_external"]["env"]["KALI_API_KEY"] == "${KALI_EXTERNAL_API_KEY}"
    assert cfg["kali_internal"]["env"]["KALI_API_KEY"] == "${KALI_INTERNAL_API_KEY}"
