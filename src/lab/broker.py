"""Credential broker: OAuth seed, agent token exchange, gateway internal tokens, revoke/offboard."""
import base64
import hashlib
import secrets
import time
import uuid
from urllib.parse import urlencode

import httpx
import jwt as pyjwt
from fastapi import Body, FastAPI, Header, HTTPException, Query
from fastapi.responses import JSONResponse, RedirectResponse

from . import auth, config, crypto, db

app = FastAPI(title="lab broker")


def _vendor_post(path, payload):
    return httpx.post(config.url("vendor") + path, json=payload, timeout=10)


def _needs_connection_url(human, service):
    return f"{config.url('broker')}/connect/{service}?human={human}"


def _save_connection(human, service, tok, now):
    con = db.connect()
    con.execute(
        """INSERT INTO connections(human_id, service, access_enc, refresh_enc, scopes, expires_at, rotated_at, refresh_counter, status)
           VALUES(?,?,?,?,?,?,?,0,'connected')
           ON CONFLICT(human_id, service) DO UPDATE SET
             access_enc=excluded.access_enc, refresh_enc=excluded.refresh_enc, scopes=excluded.scopes,
             expires_at=excluded.expires_at, rotated_at=excluded.rotated_at, status='connected'""",
        (human, service, crypto.enc(tok["access_token"]), crypto.enc(tok["refresh_token"]), tok.get("scope", ""), now + int(tok.get("expires_in", 600)), now),
    )
    con.commit()
    con.close()


def get_token(human, service, agent_jti, scope, agent_id="", profile="", tool=""):
    """Return (token, ttl, cached_flag) or (None, None, status) for needs_connection."""
    con = db.connect()
    now = time.time()
    row = con.execute("SELECT * FROM connections WHERE human_id=? AND service=?", (human, service)).fetchone()
    if not row:
        con.close()
        return None, None, "needs_connection"
    cache = con.execute(
        "SELECT * FROM kv_cache WHERE agent_jti=? AND service=? AND scope=?", (agent_jti, service, scope)
    ).fetchone()
    if cache and cache["expires_at"] > now:
        tok = crypto.dec(cache["ciphertext"])
        con.close()
        return tok, cache["expires_at"] - now, "cached"
    if row["expires_at"] and row["expires_at"] > now + config.REFRESH_SKEW:
        tok = crypto.dec(row["access_enc"])
        real_exp = row["expires_at"]
    else:
        r = _vendor_post("/token", {"grant_type": "refresh_token", "refresh_token": crypto.dec(row["refresh_enc"])})
        if r.status_code != 200:
            con.execute("UPDATE connections SET status='refresh_failed' WHERE human_id=? AND service=?", (human, service))
            con.commit()
            con.close()
            raise HTTPException(502, "vendor refresh failed: " + r.text[:120])
        j = r.json()
        now = time.time()
        con.execute(
            """UPDATE connections SET access_enc=?, refresh_enc=?, scopes=?, expires_at=?, rotated_at=?, refresh_counter=refresh_counter+1, status='connected'
               WHERE human_id=? AND service=?""",
            (crypto.enc(j["access_token"]), crypto.enc(j["refresh_token"]), j.get("scope", row["scopes"]), now + int(j.get("expires_in", 600)), now, human, service),
        )
        tok = j["access_token"]
        real_exp = now + int(j.get("expires_in", 600))
    until = min(now + config.CACHE_TTL, real_exp)
    con.execute(
        """INSERT INTO kv_cache(agent_jti, service, scope, human_id, expires_at, ciphertext) VALUES(?,?,?,?,?,?)
           ON CONFLICT(agent_jti, service, scope) DO UPDATE SET expires_at=excluded.expires_at, ciphertext=excluded.ciphertext, human_id=excluded.human_id""",
        (agent_jti, service, scope, human, until, crypto.enc(tok)),
    )
    con.commit()
    con.close()
    return tok, until - now, "fresh"


def _agent_from_header(authorization):
    tok = auth.bearer(authorization or "")
    try:
        c = auth.verify_agent(tok or "")
    except pyjwt.PyJWTError as e:
        raise HTTPException(401, f"bad agent token: {e}")
    return c


@app.get("/connect/{service}")
def connect(service: str, human: str = Query(...)):
    """OAuth seed step: browser opens this, broker redirects to vendor with PKCE state."""
    if service not in config.SERVICES:
        raise HTTPException(404, "unknown service")
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(16)
    con = db.connect()
    con.execute(
        "INSERT OR REPLACE INTO oauth_states(state, human_id, service, code_verifier, created) VALUES(?,?,?,?,?)",
        (state, human, service, verifier, time.time()),
    )
    con.commit()
    con.close()
    q = urlencode(
        {
            "response_type": "code",
            "client_id": config.CLIENT_ID,
            "redirect_uri": config.CALLBACK,
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "scope": config.SERVICES[service]["default_scope"],
            "service": service,
            "human": human,
        }
    )
    return RedirectResponse(config.url("vendor") + "/authorize?" + q, status_code=302)


@app.get("/oauth/callback")
def callback(code: str = Query(""), state: str = Query("")):
    con = db.connect()
    st = con.execute("SELECT * FROM oauth_states WHERE state=?", (state,)).fetchone()
    if not st:
        con.close()
        raise HTTPException(400, "bad state")
    con.execute("DELETE FROM oauth_states WHERE state=?", (state,))
    con.commit()
    con.close()
    r = _vendor_post(
        "/token",
        {
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": st["code_verifier"],
            "redirect_uri": config.CALLBACK,
            "client_id": config.CLIENT_ID,
        },
    )
    if r.status_code != 200:
        raise HTTPException(400, "vendor rejected code: " + r.text[:120])
    _save_connection(st["human_id"], st["service"], r.json(), time.time())
    return {"status": "connected", "service": st["service"], "human_id": st["human_id"]}


@app.post("/token/exchange")
def token_exchange(payload: dict = Body(...), authorization: str | None = Header(default=None)):
    """Agent calls this directly with its identity token and a service name.

    Mirrors the paper: validate agent identity, check (human, service) in vault, return connect URL
    if missing, else a short-lived scoped access token. NOTE: not gated by the agent's profile or by
    the service's injection/brokering mode. That is deliberate for the lab, see docs/FINDINGS.md.
    """
    claims = _agent_from_header(authorization)
    human = claims["act"]["sub"]
    service = payload.get("service", "")
    if service not in config.SERVICES:
        raise HTTPException(404, "unknown service")
    scope = payload.get("scope") or config.SERVICES[service]["default_scope"]
    t0 = time.time()
    tok, ttl, state = get_token(human, service, claims["jti"], scope, claims["sub"], "direct", "")
    db.audit(human, claims["sub"], "direct", "", "token.exchange", service, state if state == "needs_connection" else "allowed", 200, 0, 0, (time.time() - t0) * 1000, uuid.uuid4().hex[:8])
    if tok is None:
        return {"status": "needs_connection", "connect_url": _needs_connection_url(human, service)}
    return {"status": "ok", "access_token": tok, "token_type": "Bearer", "expires_in": max(1, int(ttl)), "scope": scope, "service": service}


@app.post("/internal/token")
def internal_token(payload: dict = Body(...), authorization: str | None = Header(default=None)):
    """Gateway-only: mints a narrow per-request token. gateway service JWT + agent JWT context."""
    svc = auth.bearer(authorization or "")
    try:
        auth.verify_service(svc or "", "gateway")
    except pyjwt.PyJWTError as e:
        raise HTTPException(401, f"gateway auth failed: {e}")
    try:
        claims = auth.verify_agent(payload.get("agent_jwt", ""))
    except pyjwt.PyJWTError as e:
        raise HTTPException(401, f"bad agent context: {e}")
    human = claims["act"]["sub"]
    service = payload.get("service", "")
    tool = payload.get("tool", "")
    if service not in config.SERVICES:
        raise HTTPException(404, "unknown service")
    scope = config.SERVICES[service]["default_scope"]
    t0 = time.time()
    tok, ttl, state = get_token(human, service, claims["jti"], scope, claims["sub"], "", tool)
    db.audit(human, claims["sub"], "", "", "internal.token", service, state if state == "needs_connection" else "allowed", 200, 0, 0, (time.time() - t0) * 1000, uuid.uuid4().hex[:8])
    if tok is None:
        return JSONResponse({"status": "needs_connection", "connect_url": _needs_connection_url(human, service)}, status_code=409)
    # narrow per-request token in the paper has ~15 minute lifetime. lab: vendor token is already short-lived (600 s).
    return {"access_token": tok, "expires_in": max(1, int(ttl)), "scope": scope, "service": service, "tool": tool}


def _admin_ok(x_admin_token):
    if (x_admin_token or "") != config.ADMIN_TOKEN:
        raise HTTPException(401, "admin token required")


@app.post("/admin/revoke")
def admin_revoke(payload: dict = Body(...), x_admin_token: str | None = Header(default=None)):
    _admin_ok(x_admin_token)
    human = payload.get("human_id", "")
    service = payload.get("service")
    con = db.connect()
    if service:
        con.execute("DELETE FROM connections WHERE human_id=? AND service=?", (human, service))
        con.execute("DELETE FROM kv_cache WHERE human_id=? AND service=?", (human, service))
    else:
        con.execute("DELETE FROM connections WHERE human_id=?", (human,))
        con.execute("DELETE FROM kv_cache WHERE human_id=?", (human,))
    con.execute("INSERT INTO revocations(ts, human_id, service, agent_id) VALUES(?,?,?,?)", (time.time(), human, service or "*", payload.get("agent_id", "")))
    con.commit()
    con.close()
    return {"revoked": True, "human_id": human, "service": service or "*"}


@app.post("/admin/offboard")
def admin_offboard(payload: dict = Body(...), x_admin_token: str | None = Header(default=None)):
    _admin_ok(x_admin_token)
    human = payload.get("human_id", "")
    con = db.connect()
    con.execute("DELETE FROM connections WHERE human_id=?", (human,))
    con.execute("DELETE FROM kv_cache WHERE human_id=?", (human,))
    con.execute("INSERT INTO revocations(ts, human_id, service, agent_id) VALUES(?,?,?,?)", (time.time(), human, "*", "offboard"))
    con.commit()
    con.close()
    return {"offboarded": True, "human_id": human}
