"""Mock identity service: human session tokens, RC 8693-style agent token exchange, sandbox bootstrap."""
import time
import uuid

import httpx
import jwt as pyjwt
from fastapi import FastAPI, Header, HTTPException, Request

from . import auth, config, db

app = FastAPI(title="lab idp")


def _register_agent(agent_id, name=""):
    con = db.connect()
    con.execute("INSERT OR IGNORE INTO agents(id, name, created) VALUES(?,?,?)", (agent_id, name or agent_id, time.time()))
    con.commit()
    con.close()


def _new_agent_id():
    return "agt_" + uuid.uuid4().hex[:8]


@app.get("/.well-known/openid-configuration")
def discovery():
    return {
        "issuer": config.IDP_ISSUER,
        "jwks_uri": config.url("idp") + "/jwks.json",
        "token_endpoint": config.url("idp") + "/token",
        "grant_types_supported": ["urn:ietf:params:oauth:grant-type:token-exchange"],
    }


@app.get("/jwks.json")
def jwks():
    return auth.public_jwks()


@app.post("/session")
async def session(request: Request):
    data = await request.json()
    human = data.get("human_id", "")
    if not human:
        raise HTTPException(400, "human_id required")
    return {"token": auth.issue_human_token(human), "token_type": "Bearer"}


@app.post("/token")
async def exchange(request: Request):
    """RFC 8693 style token exchange: human subject token + actor -> agent JWT."""
    data = await request.json()
    if data.get("grant_type") != "urn:ietf:params:oauth:grant-type:token-exchange":
        raise HTTPException(400, "unsupported grant_type")
    try:
        human_claims = auth.verify_human(data.get("subject_token", ""))
    except pyjwt.PyJWTError:
        raise HTTPException(401, "bad subject_token")
    actor = data.get("actor") or {}
    if isinstance(actor, str):
        actor = {"name": actor}
    agent_id = actor.get("id") or _new_agent_id()
    _register_agent(agent_id, actor.get("name", ""))
    tok = auth.issue_agent_jwt(agent_id, human_claims["sub"])
    return {
        "access_token": tok,
        "issued_token_type": "urn:ietf:params:oauth:token-type:jwt",
        "token_type": "Bearer",
        "expires_in": config.AGENT_JWT_TTL,
    }


@app.post("/sandbox/start")
async def sandbox_start(request: Request):
    """Sandbox bootstrap injects the agent JWT into the agent's environment (lab version)."""
    data = await request.json()
    human = data.get("human_id", "")
    agent_id = data.get("agent_id") or _new_agent_id()
    if not human:
        raise HTTPException(400, "human_id required")
    _register_agent(agent_id, data.get("agent_name", ""))
    tok = auth.issue_agent_jwt(agent_id, human)
    # only the identity token goes in. no vendor credentials.
    return {
        "env": {"AGENT_JWT": tok},
        "agent_id": agent_id,
        "human_id": human,
        "profile": data.get("profile", ""),
    }


@app.post("/exchange/github-session")
async def exchange_github(request: Request):
    """Coder-style path: developer's GitHub session token -> agent JWT."""
    data = await request.json()
    tok = data.get("github_session_token", "")
    r = httpx.get(config.url("vendor") + "/gh/session", params={"token": tok}, timeout=10)
    if r.status_code != 200:
        raise HTTPException(401, "bad github session")
    human = r.json()["human"]
    agent_id = data.get("agent_id") or _new_agent_id()
    _register_agent(agent_id, data.get("agent_name", ""))
    return {"agent_jwt": auth.issue_agent_jwt(agent_id, human), "agent_id": agent_id, "human_id": human}


@app.post("/service-token")
async def service_token(request: Request):
    data = await request.json()
    if data.get("secret") != config.SERVICE_SECRET:
        raise HTTPException(403, "bad service secret")
    name = data.get("name", "")
    return {"token": auth.issue_service_token(name)}
