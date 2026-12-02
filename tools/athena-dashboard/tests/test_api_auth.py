"""Integration tests: dashboard route auth gating (phase 1)."""
import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport

pytestmark = pytest.mark.asyncio


@pytest_asyncio.fixture
async def auth_client():
    import auth
    auth.set_auth_config_for_test("phase1", operator_token="op-test", agent_token="ag-test")
    from server import app
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac
    auth.set_auth_config_for_test("off")  # reset so other test modules stay open


OP = {"Authorization": "Bearer op-test"}
AG = {"Authorization": "Bearer ag-test", "X-Athena-Principal": "agent"}


async def test_resolve_approval_blocks_agent(auth_client):
    r = await auth_client.post("/api/approvals/nonexistent/resolve?approved=true", headers=AG)
    assert r.status_code == 403            # agent refused (self-approval blocked)


async def test_resolve_approval_allows_operator(auth_client):
    r = await auth_client.post("/api/approvals/nonexistent/resolve?approved=true", headers=OP)
    assert r.status_code in (200, 404)     # operator passes auth (404 = unknown id, auth OK)


async def test_resolve_approval_requires_token(auth_client):
    r = await auth_client.post("/api/approvals/nonexistent/resolve?approved=true")
    assert r.status_code == 401


async def test_delete_engagement_blocks_agent(auth_client):
    r = await auth_client.delete("/api/engagements/eng-x", headers=AG)
    assert r.status_code == 403


async def test_command_log_requires_any_token(auth_client):
    unauth = await auth_client.post("/api/command-log/start", json={"engagement_id": "eng-x"})
    assert unauth.status_code == 401
    withtok = await auth_client.post("/api/command-log/start", json={"engagement_id": "eng-x"}, headers=AG)
    assert withtok.status_code != 401      # agent token accepted (may 400/422 on payload)


async def test_add_credential_allows_agent(auth_client):
    # Credential storage is agent-allowed (authenticated): the agent harvests creds and
    # this is the only path to record one. Must accept the agent token, not 403 it.
    body = {"username": "u", "password": "p", "host": "10.0.0.1", "service": "ssh"}
    agent = await auth_client.post("/api/engagements/eng-x/credentials", json=body, headers=AG)
    assert agent.status_code not in (401, 403)   # agent token accepted (not operator-only)
    unauth = await auth_client.post("/api/engagements/eng-x/credentials", json=body)
    assert unauth.status_code == 401             # but a token is still required


# ── /api/auth/whoami: lets the browser UI learn whether it needs a token ──

async def test_whoami_without_token_reports_mode_and_no_role(auth_client):
    r = await auth_client.get("/api/auth/whoami")
    assert r.status_code == 200
    assert r.json() == {"mode": "phase1", "role": None}


async def test_whoami_operator(auth_client):
    r = await auth_client.get("/api/auth/whoami", headers=OP)
    assert r.json() == {"mode": "phase1", "role": "operator"}


async def test_whoami_agent(auth_client):
    r = await auth_client.get("/api/auth/whoami", headers=AG)
    assert r.json() == {"mode": "phase1", "role": "agent"}


async def test_whoami_wrong_token_is_not_an_error(auth_client):
    r = await auth_client.get("/api/auth/whoami", headers={"Authorization": "Bearer nope"})
    assert r.status_code == 200
    assert r.json()["role"] is None


async def test_whoami_never_returns_token_material(auth_client):
    r = await auth_client.get("/api/auth/whoami", headers=OP)
    assert "op-test" not in r.text and "ag-test" not in r.text
