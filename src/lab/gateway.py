"""MCP Gateway: profile-scoped tools/list and tools/call, credential injection, caps, content controls, audit."""
import json
import re
import time
import uuid

import httpx
import jwt as pyjwt
from fastapi import Body, FastAPI, Header, HTTPException

from . import auth, config, db

app = FastAPI(title="lab gateway")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_SVC = {"token": None}
_CAT = {}


def _service_token():
    if _SVC["token"] is None:
        r = httpx.post(
            config.url("idp") + "/service-token",
            json={"name": "gateway", "secret": config.SERVICE_SECRET},
            timeout=10,
        )
        r.raise_for_status()
        _SVC["token"] = r.json()["token"]
    return _SVC["token"]


def _agent(authorization):
    tok = auth.bearer(authorization or "")
    try:
        return auth.verify_agent(tok or ""), tok
    except pyjwt.PyJWTError as e:
        raise HTTPException(401, f"bad agent token: {e}")


def _rpc_result(rid, result):
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def _rpc_error(rid, code, message):
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


def _profile_tools(profile):
    con = db.connect()
    row = con.execute("SELECT tools_json FROM profiles WHERE name=?", (profile,)).fetchone()
    con.close()
    if not row:
        raise HTTPException(404, "unknown profile")
    return json.loads(row["tools_json"])


def _server(name):
    con = db.connect()
    row = con.execute("SELECT * FROM servers WHERE name=?", (name,)).fetchone()
    con.close()
    return row


def _catalog(server_row):
    name = server_row["name"]
    if _CAT.get(name):
        return _CAT[name]
    try:
        r = httpx.post(server_row["url"], json={"jsonrpc": "2.0", "id": 0, "method": "tools/list"}, timeout=5)
        tools = r.json().get("result", {}).get("tools", [])
    except Exception:
        tools = []
    _CAT[name] = tools
    return tools


def _apply_controls(result):
    """content policy then size caps. returns (result_or_None, tag)."""
    if not isinstance(result, dict):
        return result, None
    content = result.get("content")
    if isinstance(content, list):
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                t = item["text"]
                if "confidential" in t.lower():
                    item["text"] = "[blocked by content policy]"
                else:
                    if "@" in t:
                        t = EMAIL_RE.sub("[redacted-email]", t)
                    if "-" in t:
                        t = SSN_RE.sub("[redacted-ssn]", t)
                    item["text"] = t
    size = len(json.dumps(result).encode())
    if size > config.hard_cap():
        return {"content": [{"type": "text", "text": f"[response truncated at hard cap: {size} bytes]"}], "isError": True}, "hard"
    if size > config.soft_cap():
        return None, f"soft:{size}"
    return result, None


def _call(server_name, profile, payload, claims, raw_agent_jwt):
    rid = payload.get("id")
    params = payload.get("params") or {}
    tool = params.get("name")
    args = params.get("arguments") or {}
    srv = _server(server_name)
    if not srv:
        raise HTTPException(404, "unknown server")
    t0 = time.time()
    human = claims["act"]["sub"]
    agent_id = claims["sub"]
    req_id = uuid.uuid4().hex[:8]

    # ask the broker for the upstream token through the gateway-only endpoint
    r = httpx.post(
        config.url("broker") + "/internal/token",
        headers={"Authorization": "Bearer " + _service_token()},
        json={"agent_jwt": raw_agent_jwt, "service": srv["service"], "tool": tool},
        timeout=20,
    )
    if r.status_code in (200, 409) and r.json().get("status") == "needs_connection":
        url = r.json().get("connect_url", "")
        db.audit(human, agent_id, profile or "", server_name, tool, srv["service"], "needs_connection", 200, 0, 0, (time.time() - t0) * 1000, req_id)
        return _rpc_result(rid, {"content": [{"type": "text", "text": "needs_connection: " + url}], "isError": True})
    if r.status_code != 200:
        db.audit(human, agent_id, profile or "", server_name, tool, srv["service"], "error", r.status_code, 0, 0, (time.time() - t0) * 1000, req_id)
        return _rpc_error(rid, -32000, "upstream token error: " + r.text[:120])
    token = r.json()["access_token"]

    upstream = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool, "arguments": args},
    }
    # inject only the broker token. any Authorization the agent sent is ignored.
    up = httpx.post(srv["url"], json=upstream, headers={"Authorization": "Bearer " + token}, timeout=40)
    bytes_in = len(json.dumps(payload).encode())
    bytes_out = len(up.content)
    try:
        body = up.json()
    except Exception:
        body = {}
    if "error" in body:
        db.audit(human, agent_id, profile or "", server_name, tool, srv["service"], "allowed", up.status_code, bytes_out, bytes_in, (time.time() - t0) * 1000, req_id)
        return _rpc_error(rid, -32000, "upstream error: " + str(body.get("error"))[:200])
    result, cap = _apply_controls(body.get("result"))
    status = up.status_code
    if cap and cap.startswith("soft:"):
        n = cap.split(":")[1]
        db.audit(human, agent_id, profile or "", server_name, tool, srv["service"], "allowed", status, bytes_out, bytes_in, (time.time() - t0) * 1000, req_id)
        return _rpc_error(rid, -32001, f"response too large ({n} bytes), narrow the query")
    db.audit(human, agent_id, profile or "", server_name, tool, srv["service"], "allowed", status, bytes_out, bytes_in, (time.time() - t0) * 1000, req_id)
    return _rpc_result(rid, result)


@app.post("/mcp/profile/{profile}")
def profile_rpc(profile: str, payload: dict = Body(...), authorization: str | None = Header(default=None)):
    claims, raw = _agent(authorization)
    method = payload.get("method")
    rid = payload.get("id")
    if method == "initialize":
        return _rpc_result(
            rid,
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "lab-gateway", "version": "0.1"},
            },
        )
    if method == "tools/list":
        tools_out = []
        for ent in _profile_tools(profile):
            srv = _server(ent["server"])
            if not srv:
                continue
            for t in _catalog(srv):
                if t.get("name") == ent["tool"]:
                    tools_out.append(t)
        return _rpc_result(rid, {"tools": tools_out})
    if method == "tools/call":
        tool = (payload.get("params") or {}).get("name")
        prof = _profile_tools(profile)
        server = next((e["server"] for e in prof if e["tool"] == tool), None)
        if server is None:
            return _rpc_error(rid, -32602, "tool not in profile")
        return _call(server, profile, payload, claims, raw)
    return _rpc_error(rid, -32601, "method not found")


@app.post("/mcp/{server}")
def direct_rpc(server: str, payload: dict = Body(...), authorization: str | None = Header(default=None), x_admin_token: str | None = Header(default=None)):
    """Admin-only direct backend endpoint for debugging. agents use /mcp/profile/<name>."""
    if (x_admin_token or "") != config.ADMIN_TOKEN:
        raise HTTPException(403, "direct server endpoints are admin only in this lab")
    claims, raw = _agent(authorization)
    method = payload.get("method")
    rid = payload.get("id")
    if method == "tools/list":
        srv = _server(server)
        if not srv:
            raise HTTPException(404, "unknown server")
        return _rpc_result(rid, {"tools": _catalog(srv)})
    if method == "tools/call":
        return _call(server, None, payload, claims, raw)
    return _rpc_error(rid, -32601, "method not found")


@app.get("/admin/health")
def health(x_admin_token: str | None = Header(default=None)):
    if (x_admin_token or "") != config.ADMIN_TOKEN:
        raise HTTPException(401, "admin token required")
    return {"ok": True}
