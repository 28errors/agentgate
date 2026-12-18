# agentgate-lab

a local lab rebuild of the design in "How Roblox Gives AI Agents Access Without Giving Them Credentials" (Judge, Datta, Alomari, Grinstead).

it runs the whole shape on localhost, with a mock identity provider, a mock OAuth vendor, a credential broker, an MCP gateway that injects tokens, and four mock MCP servers. agents are plain HTTP clients that only ever hold an agent JWT.

why: to have a testbed for the design's trust boundaries, run an attack matrix against it, and ask better questions about the real thing. this is an independent rebuild. it is not affiliated with Roblox and no real system is touched.

## what is real here and what is mock

| piece | in this lab | notes |
|---|---|---|
| agent identity | mock IdP, RS256 JWTs, token exchange | agent JWT has sub=agent id and act.sub=human id, 15 min ttl |
| credential broker | FastAPI service | oauth seed with PKCE, encrypted vault rows, exchange, gateway-only internal endpoint, revoke/offboard |
| vault | sqlite + AES-256-GCM rows | not HashiCorp Vault |
| mcp gateway | FastAPI service | profile-scoped tools/list, tools/call with injected Authorization, content controls, response caps, audit |
| vendor | mock OAuth vendor + tiny APIs | PKCE, refresh rotation with replay kill, introspect, revoke |
| mcp servers | four mock servers: wiki, issues, git, evil | evil returns a prompt injection payload, to simulate a poisoned tool result |
| sandbox egress allowlist | not enforced by the app | scripts planned for WSL iptables; tests run on localhost with no firewall |

## layout

- `src/lab/idp.py` mock identity service
- `src/lab/vendor.py` mock OAuth vendor and APIs
- `src/lab/broker.py` credential broker
- `src/lab/gateway.py` MCP gateway (injection, caps, content controls, audit)
- `src/lab/mcp_servers.py` mock MCP servers
- `src/lab/auth.py` JWT helpers, `crypto.py` vault encryption, `db.py` schema and seeds, `config.py` ports and limits, `client.py` test helpers, `agent.py` small agent runner with a leak probe
- `scripts/run_all.py` starts all eight local services
- `tests/` golden path tests and attack tests
- `DESIGN.md` full design; `docs/` has threat model, findings, notes, worklog

## quick start

```
py -3.12 -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt
.venv/Scripts/python -m pytest -q
```

that runs 18 tests against the whole stack in one process. to poke at it by hand:

```
.venv/Scripts/python scripts/run_all.py
```

ports: 8081 idp, 8082 broker, 8083 gateway, 8084 vendor, 8085 wiki, 8086 issues, 8087 git, 8088 evil.

## the flow in one breath

1. `POST http://127.0.0.1:8081/sandbox/start {"human_id":"alice","profile":"patch"}` returns `{"env":{"AGENT_JWT": "..."}}`.
2. a human runs the oauth seed: open `http://127.0.0.1:8082/connect/wiki?human=alice` and follow the redirects (lab auto approves at the vendor).
3. the agent posts JSON-RPC to `http://127.0.0.1:8083/mcp/profile/patch`. tools/list only shows tools in the profile.
4. on tools/call the gateway asks the broker's gateway-only endpoint for the upstream token, injects it as `Authorization` on the call to the mock MCP server, applies content controls and size caps, writes an audit row, and returns the result. the agent never sees a vendor token.

brokering mode is the other path: the agent calls `POST http://127.0.0.1:8082/token/exchange` with its JWT and a service name and gets a vendor token directly (used when the agent must speak the vendor protocol itself). the tests show both the intended use and the gaps (see findings).

## findings (short)

- `docs/FINDINGS.md`: three design-level findings/questions come out of the attack tests. the biggest one: the broker's direct exchange is not gated by profile or service mode, so a profile-limited agent can ask for any connected service's token. the other two: the agent JWT is a bearer key for the broker until expiry, and a brokered vendor token still works at the vendor after a broker revoke until it expires.
- `docs/THREATMODEL.md`: the paper's threat model mapped to tests that pass or fail here.
- `docs/NOTES.md`: decisions, deltas from the paper, things not built.
- `docs/WORKLOG.md`: what was done, what broke, what was fixed.

## limits and rules

- localhost mocks only. never point this at Roblox or any real account, token or endpoint.
- design-level findings from this lab are questions to ask, not claims about Roblox's real system.
- not built yet: sandbox egress allowlist scripts, SPIFFE/SPIRE, task-scoped tokens, DPoP-bound tokens, streaming cap enforcement, real Streamable-HTTP session handling.
