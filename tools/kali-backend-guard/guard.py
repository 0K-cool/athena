#!/usr/bin/env python3
"""Authenticated launcher for MCP-Kali-Server.

MCP-Kali-Server's kali_server.py listens with no inbound authentication and runs
tool commands as root through a shell. This launcher leaves that file untouched:
it imports it, wraps its Flask app in KeyGuard, and runs it with the debugger off.

KeyGuard is WSGI middleware, so it sits in front of Flask's routing: every path,
including /health, unknown paths and every blueprint, needs the X-API-Key header.
There are no exemptions.

The key comes from a systemd credential (LoadCredential=kali-api-key:...), read
from $CREDENTIALS_DIRECTORY. Before kali_server is imported, the credential
directory and any legacy key variable are removed from the environment, so a
tool command that prints its environment cannot reveal them. A root shell can
still read the key file itself: this guard decides who may reach the server, it
does not sandbox what the server runs.

Stdlib only.
"""
from __future__ import annotations

import argparse
import hmac
import importlib
import json
import os
import sys
from pathlib import Path

MIN_KEY_LENGTH = 32
CREDENTIAL_NAME = "kali-api-key"
# Variables that may carry the key or point at it. Removed before kali_server loads.
_SCRUB_ENV = ("CREDENTIALS_DIRECTORY", "ATHENA_KALI_API_KEY", "KALI_API_KEY")
_UNAUTHORIZED = json.dumps({"error": "unauthorized"}).encode()


class KeyGuard:
    """WSGI middleware: pass a request on only if its X-API-Key matches."""

    def __init__(self, app, key: str):
        if not isinstance(key, str) or len(key) < MIN_KEY_LENGTH:
            raise ValueError(f"API key must be at least {MIN_KEY_LENGTH} characters")
        self.app = app
        self._expected = key.encode("utf-8")

    def __call__(self, environ, start_response):
        supplied = environ.get("HTTP_X_API_KEY", "")
        # WSGI header values are latin-1 decoded str; re-encode losslessly.
        supplied_bytes = supplied.encode("latin-1", "replace")
        if hmac.compare_digest(supplied_bytes, self._expected):
            return self.app(environ, start_response)
        start_response("401 Unauthorized", [
            ("Content-Type", "application/json"),
            ("Content-Length", str(len(_UNAUTHORIZED))),
        ])
        return [_UNAUTHORIZED]


def _fail(message: str) -> None:
    print(f"kali-backend-guard: {message}", file=sys.stderr)
    raise SystemExit(2)


def load_key(path: Path) -> str:
    """Read the key file, or exit. Error messages never include the key."""
    try:
        key = Path(path).read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        _fail(f"key file not found: {path}")
    except (OSError, UnicodeDecodeError) as exc:
        _fail(f"key file unreadable: {path} ({type(exc).__name__})")
    if len(key) < MIN_KEY_LENGTH:
        _fail(f"key in {path} is shorter than {MIN_KEY_LENGTH} characters")
    if not key.isprintable() or any(c.isspace() for c in key):
        _fail(f"key in {path} contains whitespace or control characters")
    return key


def _parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--server-dir", default="/opt/MCP-Kali-Server",
                        help="directory holding kali_server.py")
    # All interfaces on purpose: the nft input hook scopes sources on every interface,
    # including tunnels created mid-engagement, and survives an address change.
    parser.add_argument("--bind", default="0.0.0.0",  # nosec B104
                        help="address to listen on (default 0.0.0.0; the host firewall scopes sources)")
    return parser.parse_args(argv)


def main(argv=None):
    args = _parse_args(argv)
    cred_dir = os.environ.get("CREDENTIALS_DIRECTORY")
    if not cred_dir:
        _fail("CREDENTIALS_DIRECTORY is not set; run under systemd with "
              f"LoadCredential={CREDENTIAL_NAME}:<path>")
    key = load_key(Path(cred_dir) / CREDENTIAL_NAME)
    for name in _SCRUB_ENV:
        os.environ.pop(name, None)

    server_dir = str(Path(args.server_dir).resolve())
    if not (Path(server_dir) / "kali_server.py").is_file():
        _fail(f"kali_server.py not found in {server_dir}")
    # kali_server imports its blueprints by bare module name from its own directory.
    sys.path.insert(0, server_dir)
    os.chdir(server_dir)
    server = importlib.import_module("kali_server")

    server.app.wsgi_app = KeyGuard(server.app.wsgi_app, key)
    del key
    # Never the Werkzeug debugger: its console executes Python for whoever reaches it.
    server.app.run(host=args.bind, port=server.API_PORT, debug=False)
    return server


if __name__ == "__main__":
    main()
