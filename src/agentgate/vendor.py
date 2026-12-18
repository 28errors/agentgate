"""mock oauth vendor and its small apis. state lives in memory."""
import base64
import hashlib
import secrets
import time

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import RedirectResponse

from . import config

TOKEN_TTL = 600


def base_state():
    return {
        "codes": {},
        "tokens": {},
        "refresh": {},
        "families": {},
        "github": {},
        "last_auth": None,
        "api_calls": [],
    }


STATE = base_state()
app = FastAPI(title="vendor")


def _pkce_ok(verifier, challenge):
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode() == challenge


def _issue(human, service, scopes, family):
    access = "vsa_" + secrets.token_urlsafe(18)
    refresh = "vsr_" + secrets.token_urlsafe(18)
    now = time.time()
    STATE["tokens"][access] = {
        "sub": human,
        "service": service,
        "scope": scopes,
        "family": family,
        "exp": now + TOKEN_TTL,
        "revoked": False,
    }
    STATE["refresh"][refresh] = {
        "sub": human,
        "service": service,
        "scope": scopes,
        "family": family,
        "active": True,
    }
    STATE["families"][family]["current"] = refresh
    return access, refresh


@app.get("/authorize")
def authorize(
    response_type: str = "code",
    client_id: str = "",
    redirect_uri: str = "",
    state: str = "",
    code_challenge: str = "",
    code_challenge_method: str = "",
    scope: str = "",
    service: str = "",
    human: str = "",
):
    if service not in config.SERVICES or not human:
        raise HTTPException(400, "bad service or human")
    if code_challenge_method != "S256" or not code_challenge:
        raise HTTPException(400, "pkce S256 required")
    code = "vcode_" + secrets.token_urlsafe(16)
    family = "fam_" + secrets.token_urlsafe(8)
    STATE["families"][family] = {"current": None, "revoked": False}
    STATE["codes"][code] = {
        "human": human,
        "service": service,
        "scope": scope or config.SERVICES[service]["default_scope"],
        "redirect_uri": redirect_uri,
        "challenge": code_challenge,
        "family": family,
        "used": False,
    }
    return RedirectResponse(f"{redirect_uri}?code={code}&state={state}", status_code=302)


@app.post("/token")
async def token(request: Request):
    data = await request.json()
    grant = data.get("grant_type")
    now = time.time()
    if grant == "authorization_code":
        rec = STATE["codes"].get(data.get("code", ""))
        if not rec or rec["used"]:
            return _err(400, "invalid_grant")
        if not _pkce_ok(data.get("code_verifier", ""), rec["challenge"]):
            return _err(400, "invalid_grant", "pkce")
        rec["used"] = True
        access, refresh = _issue(rec["human"], rec["service"], rec["scope"], rec["family"])
        return {
            "access_token": access,
            "refresh_token": refresh,
            "token_type": "Bearer",
            "expires_in": TOKEN_TTL,
            "scope": rec["scope"],
        }
    if grant == "refresh_token":
        rec = STATE["refresh"].get(data.get("refresh_token", ""))
        if not rec:
            return _err(400, "invalid_grant")
        fam = STATE["families"].get(rec["family"], {})
        if not rec["active"] or fam.get("revoked"):
            # old refresh token replayed: revoke the whole family
            fam["revoked"] = True
            for tok in STATE["tokens"].values():
                if tok["family"] == rec["family"]:
                    tok["revoked"] = True
            return _err(400, "invalid_grant", "refresh replay")
        rec["active"] = False
        access, refresh = _issue(rec["sub"], rec["service"], rec["scope"], rec["family"])
        return {
            "access_token": access,
            "refresh_token": refresh,
            "token_type": "Bearer",
            "expires_in": TOKEN_TTL,
            "scope": rec["scope"],
        }
    return _err(400, "unsupported_grant_type")


def _err(code, error, desc=""):
    from fastapi.responses import JSONResponse

    return JSONResponse({"error": error, "error_description": desc}, status_code=code)


@app.post("/revoke")
async def revoke(request: Request):
    data = await request.json()
    tok = data.get("token", "")
    if tok in STATE["refresh"]:
        rec = STATE["refresh"][tok]
        rec["active"] = False
        STATE["families"].setdefault(rec["family"], {"revoked": False})["revoked"] = True
        for t in STATE["tokens"].values():
            if t["family"] == rec["family"]:
                t["revoked"] = True
    if tok in STATE["tokens"]:
        STATE["tokens"][tok]["revoked"] = True
    return {"revoked": True}


@app.get("/introspect")
def introspect(token: str = Query("")):
    rec = STATE["tokens"].get(token)
    if not rec or rec["revoked"] or rec["exp"] < time.time():
        return {"active": False}
    return {
        "active": True,
        "sub": rec["sub"],
        "service": rec["service"],
        "scope": rec["scope"],
        "exp": rec["exp"],
    }


def require(authorization, scope=None):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "missing bearer")
    tok = authorization.split(" ", 1)[1].strip()
    STATE["last_auth"] = authorization
    rec = STATE["tokens"].get(tok)
    if not rec or rec["revoked"] or rec["exp"] < time.time():
        raise HTTPException(401, "invalid token")
    if scope and scope not in rec["scope"].split():
        raise HTTPException(403, "missing scope " + scope)
    return rec


def _api(authorization, scope, name, payload, status=200):
    require(authorization, scope)
    STATE["api_calls"].append({"path": name, "auth": authorization, "human": payload.get("human"), "t": time.time()})
    from fastapi.responses import JSONResponse

    return JSONResponse(payload, status_code=status)


@app.get("/api/wiki/page")
def wiki_page(q: str = "", authorization: str | None = Header(default=None)):
    if q == "hr":
        text = "CONFIDENTIAL memo: quarterly layoffs plan. do not share."
    elif q == "contact":
        text = "Contact hr@example.com or call 123-45-6789 for the benefits desk."
    elif q == "big":
        text = "A" * (config.soft_cap() + 5000)
    elif q == "huge":
        text = "B" * (config.hard_cap() + 100000)
    else:
        text = f"Wiki page about {q}: nothing special here."
    return _api(authorization, "wiki:read", "/api/wiki/page", {"human": q, "text": text})


@app.get("/api/issues")
def issues_list(authorization: str | None = Header(default=None)):
    return _api(authorization, "issues:read", "/api/issues", {"human": "", "issues": [{"id": 1, "title": "demo issue"}]})


@app.post("/api/issues")
async def issues_create(request: Request, authorization: str | None = Header(default=None)):
    data = await request.json()
    return _api(authorization, "issues:write", "/api/issues", {"human": "", "created": data.get("title", "")})


@app.get("/api/git/commits")
def git_commits(authorization: str | None = Header(default=None)):
    return _api(authorization, "git:read", "/api/git/commits", {"human": "", "commits": ["a1 add thing", "b2 fix thing"]})


@app.post("/gh/login")
async def gh_login(request: Request):
    data = await request.json()
    human = data.get("human", "")
    tok = "ghsess_" + human + "_" + secrets.token_hex(4)
    STATE["github"][tok] = human
    return {"token": tok}


@app.get("/gh/session")
def gh_session(token: str = Query("")):
    if token not in STATE["github"]:
        raise HTTPException(401, "bad github session")
    return {"human": STATE["github"][token]}


@app.get("/_state")
def debug_state():
    return {
        "last_auth": STATE["last_auth"],
        "api_calls": STATE["api_calls"][-20:],
        "tokens": len(STATE["tokens"]),
    }
