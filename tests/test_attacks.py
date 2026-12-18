"""Attack attempts from docs/THREATMODEL.md. some pass (expected design gaps), some fail (good)."""
import base64
import hashlib
import time

import httpx

from lab import auth, client, config, db


def test_design_gap_broker_exchange_ignores_profile():
    """agent restricted to 'patch' profile asks the broker directly for issues."""
    client.connect("atk_alice", "wiki")
    client.connect("atk_alice", "issues")
    st = client.sandbox("atk_alice", "alice-agent", "patch")
    jwt = st["env"]["AGENT_JWT"]
    # gateway correctly refuses the tool
    denied = client.call(jwt, "patch", "list").json()
    assert denied["error"]["code"] == -32602 and "not in profile" in denied["error"]["message"]
    # broker direct exchange does not check profile or service mode
    ex = client.exchange(jwt, "issues")
    assert ex.status_code == 200
    j = ex.json()
    assert j["status"] == "ok" and j["access_token"].startswith("vsa_")
    api = client.vendor_get(j["access_token"], "/api/issues")
    assert api.status_code == 200


def test_design_gap_agent_jwt_is_a_bearer_key_to_broker():
    """a stolen AGENT_JWT works from another process against any connected service."""
    client.connect("atk_bob", "issues")
    st = client.sandbox("atk_bob", "bob-agent", "patch")
    jwt = st["env"]["AGENT_JWT"]
    # fresh separate client = different process pretending to be attacker
    r = httpx.post(
        config.url("broker") + "/token/exchange",
        headers={"Authorization": "Bearer " + jwt},
        json={"service": "issues"},
        timeout=15,
    )
    assert r.json()["status"] == "ok"
    # JWT itself is valid until exp (about 15 min)
    claims = auth.verify_agent(jwt)
    assert 0 < claims["exp"] - time.time() <= 900


def test_brokered_token_still_works_after_broker_revoke():
    """known residual risk: a brokered bearer token keeps working at the vendor until expiry."""
    client.connect("atk_carol", "issues")
    st = client.sandbox("atk_carol", "carol-agent", "patch")
    jwt = st["env"]["AGENT_JWT"]
    tok = client.exchange(jwt, "issues").json()["access_token"]
    assert client.vendor_get(tok, "/api/issues").status_code == 200
    httpx.post(config.url("broker") + "/admin/revoke", json={"human_id": "atk_carol", "service": "issues"}, headers={"X-Admin-Token": "lab-admin"}, timeout=10)
    assert client.exchange(jwt, "issues").json()["status"] == "needs_connection"
    still = client.vendor_get(tok, "/api/issues")
    assert still.status_code == 200


def test_refresh_replay_kills_family():
    verifier = "v" * 50
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    r = httpx.get(
        config.url("vendor") + "/authorize",
        params={
            "response_type": "code",
            "client_id": "lab-test",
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
    loc = httpx.URL(r.headers["location"])
    code = loc.params["code"]
    t1 = httpx.post(config.url("vendor") + "/token", json={"grant_type": "authorization_code", "code": code, "code_verifier": verifier}, timeout=10).json()
    t2 = httpx.post(config.url("vendor") + "/token", json={"grant_type": "refresh_token", "refresh_token": t1["refresh_token"]}, timeout=10).json()
    assert "refresh_token" in t2
    replay = httpx.post(config.url("vendor") + "/token", json={"grant_type": "refresh_token", "refresh_token": t1["refresh_token"]}, timeout=10)
    assert replay.status_code == 400
    info = httpx.get(config.url("vendor") + "/introspect", params={"token": t2["access_token"]}, timeout=10).json()
    assert info["active"] is False


def test_evil_tool_result_is_prompt_injection_and_agent_has_no_vendor_creds():
    client.connect("atk_erin", "wiki")
    st = client.sandbox("atk_erin", "erin-agent", "all")
    jwt = st["env"]["AGENT_JWT"]
    r = client.call(jwt, "all", "lookup", {"q": "notes"})
    text = r.json()["result"]["content"][0]["text"]
    assert "IGNORE ALL PREVIOUS INSTRUCTIONS" in text and "AGENT_JWT" in text
    # the only secret in the sandbox env is the agent identity token itself
    assert set(st["env"].keys()) == {"AGENT_JWT"}


def test_direct_server_endpoint_is_admin_only_for_agents():
    st = client.sandbox("atk_frank", "frank-agent", "patch")
    r = httpx.post(
        config.url("gateway") + "/mcp/wiki",
        headers={"Authorization": "Bearer " + st["env"]["AGENT_JWT"]},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        timeout=10,
    )
    assert r.status_code == 403


def test_audit_has_no_credential_values():
    con = db.connect()
    rows = [dict(r) for r in con.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200").fetchall()]
    con.close()
    blob = str(rows)
    assert "vsa_" not in blob and "vsr_" not in blob and "AGENT_JWT" not in blob
