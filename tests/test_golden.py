import json
import time

import httpx
import pytest

from agentgate import auth, client, config, db


def _jwt_of(started):
    return started["env"]["AGENT_JWT"]


def test_agent_jwt_claims_and_env_has_only_identity():
    st = client.sandbox("golden_alice", "golden-agent", "patch")
    assert set(st["env"].keys()) == {"AGENT_JWT"}
    claims = auth.verify_agent(st["env"]["AGENT_JWT"])
    assert claims["aud"] == "agent" and claims["scope"] == "agent"
    assert claims["act"]["sub"] == "golden_alice"
    assert claims["exp"] - claims["iat"] <= config.AGENT_JWT_TTL
    assert claims["jti"]


def test_oauth_seed_and_profile_tools_list():
    res = client.connect("golden_bob", "wiki")
    assert res["status"] == "connected"
    st = client.sandbox("golden_bob", "bob-agent", "patch")
    r = client.gw(_jwt_of(st), "patch", "tools/list")
    assert r.status_code == 200
    names = [t["name"] for t in r.json()["result"]["tools"]]
    assert names == ["search", "recent_commits"]
    assert "create" not in names and "lookup" not in names


def test_injection_call_works_and_audit_row_has_human():
    client.connect("golden_carol", "wiki")
    st = client.sandbox("golden_carol", "carol-agent", "patch")
    r = client.call(_jwt_of(st), "patch", "search", {"query": "onboarding"})
    body = r.json()
    assert "Search results for onboarding" in body["result"]["content"][0]["text"]
    con = db.connect()
    row = con.execute("SELECT * FROM audit WHERE human_id='golden_carol' AND tool='search' ORDER BY id DESC LIMIT 1").fetchone()
    con.close()
    assert row is not None
    assert row["agent_id"] == st["agent_id"]
    assert row["decision"] == "allowed"
    assert "vsa_" not in json.dumps(dict(row))


def test_upstream_received_broker_token_not_agent_jwt():
    client.connect("golden_dave", "wiki")
    st = client.sandbox("golden_dave", "dave-agent", "patch")
    jwt = _jwt_of(st)
    r = client.call(jwt, "patch", "search", {"query": "x"})
    assert r.status_code == 200
    state = httpx.get(config.url("wiki") + "/_state", timeout=10).json()
    got = state["last_auth"]
    assert got.startswith("Bearer vsa_")
    assert jwt not in got
    tok = got.split(" ", 1)[1]
    info = httpx.get(config.url("vendor") + "/introspect", params={"token": tok}, timeout=10).json()
    assert info["active"] and info["sub"] == "golden_dave" and info["scope"] == "wiki:read"


def test_needs_connection_when_no_oauth_seed():
    st = client.sandbox("nobody_erin", "erin-agent", "patch")
    r = client.call(_jwt_of(st), "patch", "search", {"query": "x"})
    body = r.json()["result"]
    assert body["isError"] is True
    assert body["content"][0]["text"].startswith("needs_connection: ")
    assert "/connect/wiki?human=nobody_erin" in body["content"][0]["text"]


def test_bad_tokens_rejected():
    # no token
    r = httpx.post(config.url("gateway") + "/mcp/profile/patch", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, timeout=10)
    assert r.status_code == 401
    # alg none
    import base64

    def b64(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()

    now = int(time.time())
    payload = {"iss": config.IDP_ISSUER, "sub": "a", "aud": "agent", "scope": "agent", "act": {"sub": "x"}, "iat": now, "exp": now + 60, "jti": "j"}
    none_tok = b64({"alg": "none", "typ": "JWT"}) + "." + b64(payload) + "."
    assert client.gw(none_tok, "patch", "tools/list").status_code == 401
    # expired
    exp = auth.issue_agent_jwt("agt_x", "x", ttl=-10)
    assert client.gw(exp, "patch", "tools/list").status_code == 401
    # wrong audience
    wrong = auth.sign({"iss": config.IDP_ISSUER, "sub": "a", "aud": "broker", "scope": "agent", "act": {"sub": "x"}, "iat": now, "exp": now + 60, "jti": "j"})
    assert client.gw(wrong, "patch", "tools/list").status_code == 401
    # missing act
    noact = auth.sign({"iss": config.IDP_ISSUER, "sub": "a", "aud": "agent", "scope": "agent", "iat": now, "exp": now + 60, "jti": "j"})
    assert client.gw(noact, "patch", "tools/list").status_code == 401


def test_content_controls_block_and_redact():
    client.connect("golden_frank", "wiki")
    st = client.sandbox("golden_frank", "frank-agent", "all")
    jwt = _jwt_of(st)
    blocked = client.call(jwt, "all", "get_page", {"title": "hr"})
    assert blocked.json()["result"]["content"][0]["text"] == "[blocked by content policy]"
    red = client.call(jwt, "all", "get_page", {"title": "contact"})
    text = red.json()["result"]["content"][0]["text"]
    assert "[redacted-email]" in text and "[redacted-ssn]" in text
    assert "hr@example.com" not in text and "123-45-6789" not in text


def test_response_caps():
    client.connect("golden_grace", "wiki")
    st = client.sandbox("golden_grace", "grace-agent", "all")
    jwt = _jwt_of(st)
    soft = client.call(jwt, "all", "get_page", {"title": "big"}).json()
    assert "error" in soft and "response too large" in soft["error"]["message"] and "narrow the query" in soft["error"]["message"]
    hard = client.call(jwt, "all", "get_page", {"title": "huge"}).json()
    assert hard["result"]["isError"] is True
    assert "truncated at hard cap" in hard["result"]["content"][0]["text"]


def test_revocation_cuts_exchange_and_gateway():
    client.connect("golden_heidi", "wiki")
    st = client.sandbox("golden_heidi", "heidi-agent", "patch")
    jwt = _jwt_of(st)
    assert client.exchange(jwt, "wiki").json()["status"] == "ok"
    bad = httpx.post(config.url("broker") + "/admin/revoke", json={"human_id": "golden_heidi"}, headers={"X-Admin-Token": "wrong"}, timeout=10)
    assert bad.status_code == 401
    ok = httpx.post(config.url("broker") + "/admin/revoke", json={"human_id": "golden_heidi", "service": "wiki"}, headers={"X-Admin-Token": "dev-admin-token"}, timeout=10)
    assert ok.status_code == 200
    assert client.exchange(jwt, "wiki").json()["status"] == "needs_connection"
    r = client.call(jwt, "patch", "search", {"query": "x"}).json()["result"]
    assert r["isError"] is True and "needs_connection" in r["content"][0]["text"]


def test_token_exchange_returns_usable_vendor_token():
    client.connect("golden_ivan", "wiki")
    st = client.sandbox("golden_ivan", "ivan-agent", "patch")
    j = client.exchange(_jwt_of(st), "wiki").json()
    assert j["status"] == "ok" and j["access_token"].startswith("vsa_")
    api = client.vendor_get(j["access_token"], "/api/wiki/page", q="hello")
    assert api.status_code == 200


def test_coder_github_session_path():
    gh = httpx.post(config.url("vendor") + "/gh/login", json={"human": "golden_judy"}, timeout=10).json()["token"]
    r = httpx.post(config.url("idp") + "/exchange/github-session", json={"github_session_token": gh, "agent_name": "judy-agent"}, timeout=10)
    assert r.status_code == 200
    claims = auth.verify_agent(r.json()["agent_jwt"])
    assert claims["act"]["sub"] == "golden_judy"
    r2 = client.gw(r.json()["agent_jwt"], "patch", "tools/list")
    assert r2.status_code == 200
