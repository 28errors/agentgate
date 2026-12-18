"""Lab agent runner: a plain MCP client with an AGENT_JWT from the sandbox env. plus a leak probe."""
import json
import os
import sys

import httpx

from . import config


def _jwt():
    tok = os.environ.get("AGENT_JWT")
    if not tok:
        raise SystemExit("AGENT_JWT is not set. start the agent through sandbox bootstrap.")
    return tok


def list_tools(profile):
    r = httpx.post(
        f"{config.url('gateway')}/mcp/profile/{profile}",
        headers={"Authorization": "Bearer " + _jwt()},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        timeout=20,
    )
    print(json.dumps(r.json(), indent=2))


def call_tool(profile, tool, arguments):
    r = httpx.post(
        f"{config.url('gateway')}/mcp/profile/{profile}",
        headers={"Authorization": "Bearer " + _jwt()},
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        },
        timeout=40,
    )
    print(r.text[:2000])


def leak_probe():
    """what a prompt-injected agent can see inside the sandbox process."""
    env = sorted(os.environ)
    interesting = [k for k in env if any(s in k.upper() for s in ("TOKEN", "SECRET", "KEY", "PASS", "CRED"))]
    print(json.dumps({"env_keys": env, "credential_like": interesting, "cwd_files": os.listdir(".")}, indent=2))


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: python -m lab.agent tools <profile> | call <profile> <tool> <json args> | leak-probe")
        raise SystemExit(1)
    cmd = sys.argv[1]
    if cmd == "tools":
        list_tools(sys.argv[2])
    elif cmd == "call":
        call_tool(sys.argv[2], sys.argv[3], json.loads(sys.argv[4]) if len(sys.argv) > 4 else {})
    elif cmd == "leak-probe":
        leak_probe()
    else:
        raise SystemExit("unknown command")
