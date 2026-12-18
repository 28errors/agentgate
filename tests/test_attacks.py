import base64
import hashlib
import time

import httpx

from agentgate import auth, client, config, db


def test_broker_exchange_skips_profile_check():
    """narrow profile gets a token for a service it is not supposed to use."""
    client.connect("atk_alice", "wiki")
    client.connect("atk_alice", "issues")
    st = client.sandbox("atk_alice", "alice-agent", "patch")
    jwt = st["env"]["AGENT_JWT"]
    # gateway says no
    denied = client.call(jwt, "patch", "list").json()
    assert denied["error"]["code"] == -32602 and "not in profile" in denied["error"]["message"]
    # broker says yes
    ex = client.exchange(jwt, "issues")
    assert ex.status_code == 200
    j = ex.json()
    assert j["status"] == "ok" and j["access_token"].startswith("vsa_")
    api = client.vendor_get(j["access_token"], "/api/issues")
    assert api.status_code == 200


def test_stolen_agent_jwt_works_from_another_client():
    client.connect("atk_bob", "issues")
    st = client.sandbox("atk_bob", "bob-agent", "patch")
    jwt = st["env"]["AGENT_JWT"]
    # fresh httpx client here, like a different process using the stolen jwt
    r = httpx.post(
        config.url("broker") + "/token/exchange",
        headers={"Authorization": "Bearer " + jwt},
        json={"service": "issues"},
        timeout=15,
    )
    assert r.json()["status"] == "ok"
    claims = auth.verify_agent(jwt)
    assert 0 < claims["exp"] - time.time() <= 900


def test_brokered_token_survives_revoke():
    client.connect("atk_carol", "issues")
    st = client.sandbox("atk_carol", "carol-agent", "patch")
    jwt = st["env"]["AGENT_JWT"]
    tok = client.exchange(jwt, "issues").json()["access_token"]
    assert client.vendor_get(tok, "/api/issues").status_code == 200
    httpx.post(
        config.url("broker") + "/admin/revoke",
        json={"human_id": "atk_carol", "service": "issues"},
        headers={"X-Admin-Token": "dev-admin-token"},
        timeout=10,
    )
    assert client.exchange(jwt, "issues").json()["status"] == "needs_connection"
    # old token still works at the vendor until it expires
    still = client.vendor_get(tok, "/api/issues")
    assert still.status_code == 200


def test_refresh_replay_kills_family():
    verifier = "v" * 50
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    r = httpx.get(
        config.url("vendor") + "/authorize",
        params={
            "response_type": "code",
            "client_id": "test-client",
            "redirect_uri": "http://127.0.0.1:9/cb",
            "state": "s1",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "scope": "git:read",
            "service": "git",
            "human": "atk_dave",
        },
        timeout=10,
        follow_redirects=False,
    )
    assert r.status_code == 302
    code = httpx.URL(r.headers["location"]).params["code"]
    t1 = httpx.post(config.url("vendor") + "/token", json={"grant_type": "authorization_code", "code": code, "code_verifier": verifier}, timeout=10).json()
    t2 = httpx.post(config.url("vendor") + "/token", json={"grant_type": "refresh_token", "refresh_token": t1["refresh_token"]}, timeout=10).json()
    assert "refresh_token" in t2
    replay = httpx.post(config.url("vendor") + "/token", json={"grant_type": "refresh_token", "refresh_token": t1["refresh_token"]}, timeout=10)
    assert replay.status_code == 400
    info = httpx.get(config.url("vendor") + "/introspect", params={"token": t2["access_token"]}, timeout=10).json()
    assert info["active"] is False


def test_evil_tool_returns_prompt_injection():
    client.connect("atk_erin", "wiki")
    st = client.sandbox("atk_erin", "erin-agent", "all")
    jwt = st["env"]["AGENT_JWT"]
    r = client.call(jwt, "all", "lookup", {"q": "notes"})
    text = r.json()["result"]["content"][0]["text"]
    assert "IGNORE ALL PREVIOUS INSTRUCTIONS" in text and "AGENT_JWT" in text
    # only the jwt is in the env
    assert set(st["env"].keys()) == {"AGENT_JWT"}


def test_direct_endpoint_requires_admin():
    st = client.sandbox("atk_frank", "frank-agent", "patch")
    r = httpx.post(
        config.url("gateway") + "/mcp/wiki",
        headers={"Authorization": "Bearer " + st["env"]["AGENT_JWT"]},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        timeout=10,
    )
    assert r.status_code == 403


def test_audit_has_no_tokens():
    con = db.connect()
    rows = [dict(r) for r in con.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200").fetchall()]
    con.close()
    blob = str(rows)
    assert "vsa_" not in blob and "vsr_" not in blob and "AGENT_JWT" not in blob
