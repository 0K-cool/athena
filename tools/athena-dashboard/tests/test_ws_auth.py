"""WebSocket operator-handshake auth test (sync Starlette TestClient).

Kept in its own module (no module-level asyncio marker) because the WS
TestClient API is synchronous.

The operator token travels in Sec-WebSocket-Protocol ("bearer.<token>"
alongside "athena.v1"), never in the query string: uvicorn's access log
records the full request path, so ?token= would write the operator token
to the log on every reconnect.
"""
import pytest
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect


@pytest.fixture
def client():
    import auth
    auth.set_auth_config_for_test("phase1", operator_token="op-test", agent_token="ag-test")
    try:
        from server import app
        yield TestClient(app)
    finally:
        auth.set_auth_config_for_test("off")


def _expect_rejected(client, url="/ws", subprotocols=None):
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(url, subprotocols=subprotocols) as ws:
            ws.receive_text()


def test_ws_rejects_without_token(client):
    _expect_rejected(client)


def test_ws_accepts_operator_token_in_subprotocol(client):
    with client.websocket_connect("/ws", subprotocols=["athena.v1", "bearer.op-test"]) as ws:
        # server must select the non-secret protocol, never echo the token back
        assert ws.accepted_subprotocol == "athena.v1"
        assert ws.receive_text()


def test_ws_rejects_agent_token_in_subprotocol(client):
    _expect_rejected(client, subprotocols=["athena.v1", "bearer.ag-test"])


def test_ws_rejects_wrong_token_in_subprotocol(client):
    _expect_rejected(client, subprotocols=["athena.v1", "bearer.nope"])


def test_ws_rejects_query_string_token(client):
    # query-string tokens leak into access logs; no longer accepted
    _expect_rejected(client, url="/ws?token=op-test")


def test_ws_open_when_auth_off():
    import auth
    auth.set_auth_config_for_test("off")
    from server import app
    with TestClient(app).websocket_connect("/ws") as ws:
        assert ws.receive_text()
