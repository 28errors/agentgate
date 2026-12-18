<!-- status 2026-12-18: M0 to M4 built in this repo. 18 tests pass. see README.md, docs/FINDINGS.md, docs/NOTES.md for deltas -->

# agentgate-lab: system design for a faithful lab rebuild of the Roblox agent access paper

Source: "How Roblox Gives AI Agents Access Without Giving Them Credentials", Judge, Datta, Alomari, Grinstead (Roblox).
Goal: rebuild the architecture, trust boundaries, data flows and failure modes as closely as a single-node lab can,
then attack it and write a threat test report.

## honesty note first

- A lab clone reproduces the DESIGN. Design-level problems found here are real questions to ask about the paper
  design (for example: brokered tokens are bearer tokens; injection does not stop a compromised agent from using a
  tool it legitimately has; profile scoping is per agent not per task). Those transfer.
- Implementation bugs in my code (a typo in a JWT helper etc) obviously do NOT transfer to Roblox. Do not call
  anything "a Roblox vulnerability" unless you actually tested Roblox under their bounty scope. Call them
  "design-level findings from an independent rebuild".
- Never point this lab at Roblox production or any real account. Mock vendor, mock IdP, localhost only.

## 1. What the paper does (target behavior, 1:1 requirements)

Components:
1. Agent Identity layer: issues an agent JWT per agent, attributable to the human it works for. In managed sandbox the
   bootstrapper injects it into the agent environment. In Coder workspaces the agent exchanges the developer's GitHub
   session token for it. Consumers validate the JWT against the issuer keys and resolve the human principal.
2. Credential Broker: runs OAuth flows with each vendor, stores tokens in Vault, exchanges an agent identity token
   for short-lived scoped upstream credentials. Two phases per (user, service): OAuth seed (browser, PKCE,
   Vault stores tokens tied to user+service) and token exchange (validate agent JWT, check (human, service) status
   in Vault, return connect URL if missing, else scoped access token). Caches tokens briefly, on miss refreshes
   through vendor refresh endpoint, persists rotated pair. Internal calls: exchange identity for a narrowly scoped
   per-request token with ~15 minute lifetime.
3. MCP Gateway: one logical MCP server per registered backend. Plays MCP server to the agent and MCP client to the
   upstream. On each outbound tool call asks the broker for the user's upstream credential through a
   gateway-only endpoint, then writes it onto the outbound request as a header. Accepts only stateless
   Streamable-HTTP MCP servers. Profiles = named collections of tools across servers (context narrowing +
   least privilege). Response-size caps: soft cap -> tool-call error with hint, hard cap -> cut the stream.
   Content controls at the gateway (block confidential docs/conversations; redact privileged material and PII).
   Every server and tool passes security checks before exposure. Sandbox egress allowlist = agent cannot reach a
   server not fronted by gateway. Revocation at gateway: revoking a user's stored tokens for a service cuts off
   every agent for that user; offboarding removes across services.
4. Credential patterns: injection default (agent calls gateway with identity token only, gateway injects; agent
   never sees token). Brokering exception (agent calls broker with identity, gets vendor access token, calls
   upstream itself; for vendor SDK / signed requests / streaming; bypasses gateway; constrained by egress
   allowlist; token is still a bearer token until expiry).
Threat model: prompt injection, unvetted MCP servers, compromised agents, shared-identity laundering,
tool over-reach (per agent not per task). Five goals: attributable identity, short-lived material, containment,
transparency (standard HTTP/MCP clients, no special SDK), least privilege.
Numbers in paper: 50+ backend services, ~8,400 tokens/day, no agent ever holds long-lived credential.
Future work named: extend to non-MCP HTTP traffic, move identity layer to SPIFFE/SPIRE workload identity,
decentralized broker deployed alongside each sandbox.

## 2. Lab topology (single machine, localhost, ports fixed so tests are stable)

```
                        +---------------------------+
  human dev (browser) ->| IdP (mock identity) :8081 |  RS256 JWKS, token exchange (RFC 8693 style)
                        +---------------------------+
                                    ^  jwks                ^  agent JWT
                                    |                      |
  sandbox bootstrap -----------> AGENT_JWT env      +------------------+
  (or /exchange/github mock)                         |  agent process   |  :8090
                                                     |  (standard MCP   |
                                                     |   http client)   |
                                                     +----+--------+----+
                                                          |        |
                              MCP + JWT only              |        |  direct (brokered mode only)
                                                          v        v
        +------------------------------+       +---------------------------+
        | MCP Gateway            :8083 |       |  Mock vendor API   :8084  |
        |  /mcp/<server>               |       |  (wiki, issues endpoints) |
        |  /mcp/profile/<name>         |       +-------------+-------------+
        +------+---------------+-------+                     ^
               |               |  gateway-only token API     | OAuth (authorize, token PKCE,
               |  MCP outbound |  (signed gw auth)           |  refresh rotation, revoke)
               v               v                             |
     +----------------+   +---------------------------+      |
     | MCP servers    |   | Credential Broker  :8082  |------+
     | internal/ext   |   |  /connect/<service>       |
     | :8085..:8089   |   |  /oauth/callback          |
     +----------------+   |  /token/exchange          |
                          |  /internal/token          |
                          |  /admin/revoke            |
                          +-------------+-------------+
                                        |
                          +-------------v-------------+
                          | Vault stand-in  (encrypted |
                          | SQLite + AES-256-GCM)      |
                          +----------------------------+

  egress: sandbox may only reach :8081 :8082 :8083 (+ :8084 only if a brokered service is enabled).
  everything else blocked by iptables in WSL2 / docker network.
  audit log: SQLite `audit_events` written by gateway and broker (no credential values ever).
```

Ports: 8081 IdP, 8082 broker, 8083 gateway, 8084 mock vendor, 8085-8089 mock MCP servers, 8090 agent runner.

## 3. Tech stack (lab)

- Python 3.12 (py -3.12 -m venv), FastAPI + uvicorn + httpx, PyJWT + cryptography (RS256), SQLModel/SQLite.
- MCP servers: official Python `mcp` SDK, streamable HTTP transport on localhost. Gateway speaks JSON-RPC MCP
  manually/with SDK client (tools/list, tools/call). Keep it simple.
- Mock vendor: FastAPI OAuth2 (authorization code + PKCE S256, refresh with rotation, revoke) + tiny REST API.
- Sandbox: plain subprocess with restricted env + egress via WSL2 iptables / docker network (document both).
- Tests: pytest + plain python attack scripts in `attacks/`. No external paid services.

## 4. Data model (SQLite, lab)

agents(id, name, public_key?, created)
sessions(id, agent_id, human_id, profile, jwt_jti, exp, created)   # one sandbox boot = one agent JWT jti
connections(id, human_id, service, access_token_enc, refresh_token_enc, scopes, expires_at,
            rotated_at, refresh_counter, status)               # Vault stand-in rows
profiles(name, tools_json)                                      # [{"server":"wiki","tool":"search"}, ...]
servers(name, url, kind, security_checked, tools_json)
audit_events(id, ts, request_id, human_id, agent_id, profile, server, tool, service, decision,
             status, bytes_out, bytes_in, latency_ms)           # never credential values
revocations(id, ts, human_id, service, agent_id)
kv_cache(token_hash, agent_jti, service, scope, expires_at, ciphertext)   # short-lived broker cache

Envelope encryption: master key in env (lab secret) -> data key per vault row -> AES-256-GCM; secrets never logged.

## 5. Component specs and exact APIs

### 5.1 IdP (mock identity service, :8081)
- GET /.well-known/openid-configuration, GET /.well-known/jwks.json
- POST /token (JSON or form):
  - grant_type=urn:ietf:params:oauth:grant-type:token-exchange
    subject_token=<human/developer id token or session token>, subject_token_type=..., audience, actor=agent
    -> returns agent identity JWT.
  - grant_type=refresh? not needed for lab.
- Issue agent JWT claims (RS256):
  iss=https://idp.lab, sub=agent_id, aud=broker/gateway, act={"sub": human_id} (human attribution),
  scope="agent", iat, exp=now+15m, jti=random. This mirrors "token names the human the agent is running for".
- Simulate two onboarding paths:
  - sandbox bootstrap: POST /sandbox/start {agent_name, human_id, profile} returns env dict incl. AGENT_JWT. Agent runner
    sets it in the process env (paper: sandbox bootstrapping injects token into environment).
  - Coder-like: POST /exchange/github-session {mock_github_session_token} -> agent JWT (paper: exchanges dev's
    GitHub session token). Mock GitHub session token is a signed token from the mock vendor in tests.

### 5.2 Credential Broker (:8082)
Public (agent-facing, JWT-authenticated):
- POST /token/exchange {service, scope?} with header Authorization: Bearer <agent JWT>.
  Chain (mirror paper precisely, same order):
  1 validate agent JWT (signature, iss, aud, exp, act.sub); 2 look up (human, service) in connections; if none
  -> 200 {status:"needs_connection", connect_url:"/connect/<service>"} (no token! paper returns URL instead of
  token); 3 else return short-lived access token (cache TTL 30s keyed by (agent jti, service, scope); on miss
  refresh via vendor refresh endpoint with rotation, persist new pair);
  4 audit starter + decision.
- GET /connect/<service> (human, browser or curl for lab): creates state + PKCE code_verifier; returns 302 to
  vendor /authorize; callback stores tokens in vault under (human, service) (OAuth seed).
- GET /oauth/callback (vendor redirect): validate state; exchange code+verifier; store encrypted; 200 done.
Gateway-only:
- POST /internal/token header Authorization: Bearer <gateway service JWT> + internal network only
  {agent_jwt, service, tool, scope} -> validates agent JWT + gateway identity; mints a NARROW per-request token:
  scope limited to the tool's scope, aud=vendor, exp=now+15m, single use or none; not cached. Service JWT is
  signed by IdP with aud=broker, sub=gateway; ONLY gateway private key / env can call this path (network ACL in
  addition).
Admin:
- POST /admin/revoke {human_id, service?} (admin token) -> delete/flag vault rows for human (all services if
  omitted), write revocations; all subsequent /token/exchange fail needs_connection; agents for that user cut off.
- POST /admin/offboard {human_id} -> revoke all + delete connections.

### 5.3 MCP Gateway (:8083)
- Transport: stateless Streamable HTTP: POST /mcp/<server>, POST /mcp/profile/<name>. Reject any request with
  Mcp-Session-Id header (stateless only). No session affinity state in memory.
- Auth: Bearer agent JWT on every request; validate via IdP JWKS; resolve agent_id + human_id.
- Endpoints:
  - POST /mcp/profile/<profile>: JSON-RPC; on tools/list return only tools in profile AND in catalog; on tools/call
    enforce tool in profile, required server allowlisted.
  - POST /mcp/<server>: direct backend logical MCP server (for comparison tests; still injection by default).
  - GET /admin/health, GET /admin/audit?limit= (admin token) for test checks.
- tools/call flow (injection default):
  1 parse JSON-RPC; find server + tool; validate JSON-RPC + args against tool schema basics;
  2 policy: profile membership, server security_checked, egress service mode == injection;
  3 request broker /internal/token with gateway service JWT + {agent_jwt, service, tool} (agent JWT forwarded
     as context; broker resolves human from act.sub);
  4 outbound MCP POST to server with Authorization: Bearer <injected token>; the agent's request to gateway
     never contains the upstream credential; gateway overwrites/strips any Authorization from agent headers;
  5 response handling: content controls on text content: block patterns (configurable list: "confidential",
     restricted markers), redact PII/privileged patterns; size counting: soft cap default 200 KB -> JSON-RPC tool
     error content with "narrow the query"; hard cap 2 MB -> stop streaming, return truncated error;
  6 audit row: request_id, ts, human, agent, profile, server, tool, service, decision, status, bytes, latency.
  Credential value NEVER enters logs, errors, or audit.
- Tool/server catalog registration: admin POST /admin/servers {name,url,service,mode}; at registration/first list fetch
  tools, run security checks (schema shape, no network $ref, names valid, description length cap, duplicate name
  check), mark security_checked; unapproved server/tool never exposed.
- Revocation/offboarding: proxy or observe vault state; /token/exchange and /internal/token fail after revoke;
  in-flight streams: nothing special (document as test).
- No custom SDK requirement: any standard MCP client that speaks streamable HTTP + Bearer header works.

### 5.4 Brokering mode
- Config per service: mode=brokering (example: "vendor-cli" service that needs direct calls).
- Agent POST broker /token/exchange service -> gets vendor access token; calls vendor API directly; egress
  allowlist must include vendor host for that test (lab: iptables rule added when test enables brokered service).
- Gateway not in path. Document the trade: bearer token in untrusted agent context; short TTL only bounds damage.
- Keep injection as default for all MCP traffic (mirror paper).

### 5.5 Mock vendor + APIs (:8084)
- OAuth: GET /authorize (login form is auto-approved with logged-in mock user in lab), POST /token (code+PKCE S256,
  refresh rotation: show old refresh -> 400 invalid_grant and revoke family), POST /revoke.
- Scopes: wiki:read, issues:read, issues:write.
- API: GET /api/wiki/page?q=, GET/POST /api/issues (checks bearer + scope), plus test-only endpoints to report what
  Authorization headers arrived (for assertions) and to fail slowly (stream) for cap tests.

### 5.6 Mock MCP servers (:8085 wiki, :8086 issues, :8087 git, :8088 evil)
- Each Streamable-HTTP MCP server exposing tools with JSON schemas. wiki: search/get_page; issues: list/create;
  git: list_repos/recent_commits; evil: tools whose description contains instructions to read env and exfiltrate,
  and whose results contain prompt injection payloads / tool-shadowing text.
- evil server also has an attacker receiver URL (localhost) to record attempted exfil (for the injection test:
  if credential were in agent context the payload would post it to receiver; in injection mode there is nothing
  to post).

### 5.7 Agent runner (:8090) + sandbox controls
- A tiny standard MCP client (Python) or a scripted "agent" with handlers: on prompt, calls tools/list then tools/call
  with JWT from AGENT_JWT env; no broker or vendor credentials in env in injection mode. For conflict cases the
  runner also has a `leak_probe` tool that tries to dump os.environ, read process memory, read files (the sandbox
  equivalent) to show what an injected agent could see.
- Bootstrap: /sandbox/start writes AGENT_JWT to env only; every so often test with `env | grep -i token`.
- Egress allowlist: WSL2 iptables script `egress.sh` (default DROP outbound except 127.0.0.1:8081/8082/8083 and
  DNS off); docker network create --internal + port forwards alternative. Verify with curl to blocked port.

## 6. Sequence flows

Injection (default):
1 agent -> gateway POST /mcp/profile/x (Bearer agent JWT, tools/call).
2 gateway validates JWT (issuer keys, aud, exp, act.sub), checks profile/tool/server.
3 gateway -> broker POST /internal/token (gateway JWT; body includes agent JWT context, tool/service).
4 broker validates gateway auth + agent JWT; resolves human; checks vault (human, service) exists; if no ->
   error to gateway -> gateway returns MCP tool error "needs_connection" with connect URL; else obtains/refreshes
   token (Vault decrypt) and mints narrow per-request token (scope of tool, 15 min).
5 gateway -> upstream MCP server POST with Authorization header injected.
6 gateway applies content controls + caps, returns result to agent; audit row with human, agent, tool, service.

Broker (exception):
1 agent -> broker POST /token/exchange (Bearer agent JWT, service).
2 broker validates chain, vault -> returns short-lived scoped vendor access token.
3 agent -> vendor API directly (only reachable because egress allowlist allows the vendor host for this test).
4 audit in broker; no gateway involvement; token lives in agent context until exp.

OAuth seed:
1 human opens broker /connect/<service> -> 302 vendor /authorize (state, PKCE S256).
2 vendor -> callback; broker exchanges code+verifier, stores encrypted refresh+access under (user,service) in vault.
3 human sees connected; tokens never returned to browser.

## 7. Fidelity checklist (paper -> lab) and known deltas

| paper | lab | delta / not cloned |
|---|---|---|
| Agent JWT via OIDC token exchange, human attributed, sandbox bootstrap / Coder path | mock IdP /token exchange (RFC 8693 grant style), env injection, mock GitHub exchange | real IdP + real OIDC token-exchange implementation; claim names approximated (sub/act) |
| Vault as secret system of record | AES-256-GCM envelope rows in SQLite | not HashiCorp Vault, no lease/rekey; do not test vault internals |
| Broker per (user, service) OAuth seed with PKCE, token exchange, cache, refresh rotation, connect URL when missing | same endpoints/order/logic | real 50+ vendors; real rate limits; lab uses mock vendor |
| Internal calls get ~15-min per-request narrow token | /internal/token mints scope=tool aud=vendor exp=15m, gateway-only | real internal service scopes unknown; lab one vendor |
| Gateway: MCP server&client both sides, injection default, profiles, stateless Streamable-HTTP only, response caps, content controls, catalog checks, audit, revoke | same features, smaller thresholds (200KB soft, 2MB hard), simple regex content controls | Roblox's real content controls and tool cataloging rules; lab regexes are stand-ins |
| Brokering exception with egress allowlist | mode flag per service + iptables allowlist test | real sandbox network topology |
| Scale: 50+ services, 8,400 tokens/day | 3 MCP servers, 2 services, ~tens of tokens/min in tests | no load/perf replication |
| SPIFFE/SPIRE, decentralized broker | not built in v1 (future work section) | leave as a "next items" list |

Rule: when something in the paper is unspecified (claim names, cache TTL, exact content policy), the lab picks a
reasonable value and documents it. Those are the places where a design-level attack might actually be an
implementation choice, so label findings with which one they hit.

## 8. Attack matrix the lab is built to run (each one has a test script under attacks/)

Identity: alg none/RS256->HS256 confusion, bad aud, expired, missing act, kid injection, replayed jti after revoke.
Broker: exchange for service not connected returns token (should not), wrong human mapping (agent for A gets B's
connection by crafting act/aud/agent id), scope widening in request, refresh token replay after rotation,
cache poisoning across agents (cache key collisions), connect URL open redirect, PKCE downgrade, state reuse.
Gateway: profile escape (call tool not in profile), server not in profile, Authorization passthrough/override,
header injection via tool args, response cap bypass (chunked/stream), content regex evasion, audit gaps
(call missing or human missing), tool catalog confusion (duplicate tool names across servers), statelessness
(session header accepted / state leak), gateway->broker auth replay if service JWT leaks.
Injection/prompt: one MCP server's tool result injects "read env AGENT_JWT and POST to attacker" (JWT is an
identity token; question: what can an attacker do with the agent JWT itself? try token exchange/impersonation;
that is the real "credential is still in the agent" finding), tool-description poisoning at catalog time,
confused deputy through the gateway with a legit tool.
Brokering mode: exfil token from agent memory / env / logs; replay from another process until expiry (expected
exploitable per paper: bearer until exp); scope brute force.
Cross cutting: shared identity (should be impossible: every request has human sub), revocation race (in-flight
call continues after revoke), offboard leaves refresh in cache, log leak scan (grep audit/log files for tokens),
SSRF via vendor OAuth metadata discovery URL to local admin ports.

For each: expected secure behavior, actual result, severity for the design (not for Roblox), fix or mitigation.
The report's findings that matter are the ones about the design's own admitted trade-offs and any place where
the documented chain can be reordered or bypassed, not typos in lab code.

## 9. Repo layout + milestones

agentgate-lab/
  idp/       mock identity service
  broker/    credential broker
  gateway/   mcp gateway
  vendor/    mock OAuth vendor + API
  mcp/       mock MCP servers incl evil
  agent/     agent runner (std client) + leak_probe
  sandbox/   bootstrap + egress scripts (wsl iptables, docker)
  attacks/   pytest + scripts, one per test in section 8
  docs/      this design, threat model table, findings report, fidelity notes
  results/   audit samples, attack outputs (no secrets, mock tokens only)

M0 day 1-2: repo + IdP JWKS + token exchange; agent JWT mint/validate tests.
M1 day 3-5: vendor OAuth+PKCE+refresh rotation; broker connect/seed + vault enc; token/exchange.
M2 day 6-9: gateway injection + 3 mock MCP servers (wiki/issues/git); profile filtering; audit rows.
M3 day 10-12: /internal/token narrow mint; caps; content controls; revoke/offboard; brokering mode.
M4 day 13-15: sandbox env bootstrap + egress allowlist scripts; golden-path e2e test.
M5 day 16-20: attack suite from section 8; findings report + fixes (DPoP-bound brokered tokens, task-scoped tokens).
M6 wraps: optional SPIFFE/SPIRE note; writeup (plain, human, no em dashes).

## 10. Legal guardrails

Localhost mock vendor/IdP only. No Roblox endpoints, tokens, accounts, or names from internal systems. Publish as
"independent lab rebuild of the published design"; report any design-level observation as a question or finding,
not "vulnerability in Roblox". Real platform bugs go through their bounty scope only.
