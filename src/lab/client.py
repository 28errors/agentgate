"""Small helpers used by tests and demos to talk to the running lab."""
import httpx

from . import config


def session(human):
    r = httpx.post(config.url("idp") + "/session", json={"human_id": human}, timeout=10)
    r.raise_for_status()
    return r.json()["token"]


def sandbox(human, agent_name="agent", profile="patch"):
    r = httpx.post(
        config.url("idp") + "/sandbox/start",
        json={"human_id": human, "agent_name": agent_name, "profile": profile},
        timeout=10,
    )
    r.raise_for_status()
    return r.json()


def connect(human, service):
    """run the OAuth seed flow: broker -> vendor authorize -> broker callback."""
    c = httpx.Client(follow_redirects=False, timeout=15)
    r1 = c.get(config.url("broker") + f"/connect/{service}", params={"human": human})
    assert r1.status_code == 302, r1.text
    r2 = c.get(r1.headers["location"])
    assert r2.status_code == 302, r2.text
    r3 = c.get(r2.headers["location"])
    assert r3.status_code == 200, r3.text
    return r3.json()


def gw(jwt, profile, method, params=None, extra_headers=None):
    headers = {"Authorization": "Bearer " + jwt} if jwt else {}
    if extra_headers:
        headers.update(extra_headers)
    return httpx.post(
        config.url("gateway") + f"/mcp/profile/{profile}",
        headers=headers,
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
        timeout=60,
    )


def call(jwt, profile, tool, arguments=None, extra_headers=None):
    return gw(jwt, profile, "tools/call", {"name": tool, "arguments": arguments or {}}, extra_headers)


def exchange(jwt, service):
    return httpx.post(
        config.url("broker") + "/token/exchange",
        headers={"Authorization": "Bearer " + jwt},
        json={"service": service},
        timeout=15,
    )


def vendor_get(token, path, **params):
    return httpx.get(config.url("vendor") + path, params=params, headers={"Authorization": "Bearer " + token}, timeout=15)
