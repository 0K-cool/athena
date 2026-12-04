"""Agent prompts must authenticate the dashboard calls that require it.

LLM agents call the dashboard with plain curl from their local Bash tool. In
ATHENA_AUTH_MODE=phase1, POST /api/engagements/{eid}/credentials requires a token
(agent-allowed), so a prompt that omits the headers makes every harvested
credential 401 and silently drop. The token is referenced by env var name only:
its value must never be rendered into a prompt.
"""
import re

import pytest

AUTH_HEADER = 'Authorization: Bearer $ATHENA_AGENT_TOKEN'
PRINCIPAL_HEADER = 'X-Athena-Principal: agent'
FAKE_TOKEN = "agent-token-value-must-not-render-0123456789"


def _rendered_prompts(monkeypatch):
    monkeypatch.setenv("ATHENA_AGENT_TOKEN", FAKE_TOKEN)
    import agent_configs as ac
    out = {}
    for code, role in ac.get_all_roles().items():
        out[code] = ac.format_prompt(role, "eng-x", "10.0.0.1")
    return out


def _credential_posts(prompt: str):
    lines = prompt.splitlines()
    for i, line in enumerate(lines):
        if re.search(r'POST\s+\S*/api/engagements/[^/\s]+/credentials', line):
            yield i, "\n".join(lines[i:i + 5])


def test_some_prompt_instructs_credential_posts(monkeypatch):
    found = [c for c, p in _rendered_prompts(monkeypatch).items() if list(_credential_posts(p))]
    assert found, "expected at least one role to POST credentials (test would be vacuous)"


def test_every_credential_post_carries_agent_auth_headers(monkeypatch):
    missing = []
    for code, prompt in _rendered_prompts(monkeypatch).items():
        for lineno, block in _credential_posts(prompt):
            if AUTH_HEADER not in block or PRINCIPAL_HEADER not in block:
                missing.append(f"{code} line {lineno}: {block.splitlines()[0].strip()}")
    assert not missing, "credential POSTs without agent auth headers:\n" + "\n".join(missing)


def test_token_value_never_rendered_into_any_prompt(monkeypatch):
    for code, prompt in _rendered_prompts(monkeypatch).items():
        assert FAKE_TOKEN not in prompt, f"{code} prompt contains the agent token value"


# ── The agent subprocess must actually receive the token ──
# Prompts tell agents to use $ATHENA_AGENT_TOKEN; that only works if the SDK options
# pass it. Building the options for real also catches runtime errors (e.g. a missing
# import) that no other test exercises: options are otherwise only built at spawn.

@pytest.mark.parametrize("code", ["EX", "PE", "DA"])
def test_role_agent_options_carry_agent_token(monkeypatch, code):
    monkeypatch.setenv("ATHENA_AGENT_TOKEN", FAKE_TOKEN)
    import agent_configs as ac
    from sdk_agent import AthenaAgentSession
    session = AthenaAgentSession.create_for_role(ac.get_role(code), "eng-x", "10.0.0.1")
    opts = session._build_options()
    assert opts.env.get("ATHENA_AGENT_TOKEN") == FAKE_TOKEN


def test_single_agent_options_carry_agent_token(monkeypatch):
    monkeypatch.setenv("ATHENA_AGENT_TOKEN", FAKE_TOKEN)
    from sdk_agent import AthenaAgentSession
    opts = AthenaAgentSession("eng-x", "10.0.0.1")._build_options()
    assert opts.env.get("ATHENA_AGENT_TOKEN") == FAKE_TOKEN
