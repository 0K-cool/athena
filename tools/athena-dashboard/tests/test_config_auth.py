"""Config-mutation routes are operator-only.

/api/config/update can rewrite KALI_*_URL (redirects every Kali call, X-API-Key
included, to an attacker host) and secret keys; /api/config/rag can set
vex_rag_path/vex_rag_module (module load path); /api/config/toggle starts/stops
integrations. None of these are agent actions, and none may be unauthenticated.
"""
import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport

pytestmark = pytest.mark.asyncio

OP = {"Authorization": "Bearer op-test"}
AG = {"Authorization": "Bearer ag-test", "X-Athena-Principal": "agent"}

# Payloads chosen so the operator path performs no write:
#   update: only non-whitelisted keys -> rejected, nothing saved
#   rag:    _save_config is stubbed in the fixture
#   toggle: unknown integration -> no init/shutdown
ROUTES = [
    ("/api/config/update", {"NOT_A_WRITABLE_KEY": "x"}),
    ("/api/config/rag", {}),
    ("/api/config/toggle", {"integration": "no-such-integration", "enabled": False}),
]


@pytest_asyncio.fixture
async def auth_client(monkeypatch):
    import auth
    import server
    auth.set_auth_config_for_test("phase1", operator_token="op-test", agent_token="ag-test")
    monkeypatch.setattr(server, "_save_config", lambda: True)
    monkeypatch.setattr(server, "_write_env_file", lambda updates: pytest.fail("env write"))
    transport = ASGITransport(app=server.app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac
    auth.set_auth_config_for_test("off")


@pytest.mark.parametrize("path,body", ROUTES)
async def test_config_route_requires_token(auth_client, path, body):
    r = await auth_client.post(path, json=body)
    assert r.status_code == 401


@pytest.mark.parametrize("path,body", ROUTES)
async def test_config_route_blocks_agent(auth_client, path, body):
    r = await auth_client.post(path, json=body, headers=AG)
    assert r.status_code == 403


@pytest.mark.parametrize("path,body", ROUTES)
async def test_config_route_allows_operator(auth_client, path, body):
    r = await auth_client.post(path, json=body, headers=OP)
    assert r.status_code not in (401, 403)


async def test_unauth_kali_url_rewrite_never_reaches_env(auth_client):
    # The concrete attack: redirect Kali traffic (and its API key) elsewhere.
    r = await auth_client.post("/api/config/update",
                               json={"KALI_EXTERNAL_URL": "http://attacker.invalid:5000"})
    assert r.status_code == 401   # _write_env_file stub would pytest.fail if reached
