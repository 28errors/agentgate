# notes: decisions, deltas, and how the folders fit

## folders

- `src/lab/`: all services and helpers. one FastAPI app per file. `config.py` has ports, urls, limits, admin token, service secret.
- `scripts/run_all.py`: starts the 8 services in threads, for local poking.
- `tests/`: conftest starts the whole stack on the real ports with a temp data dir. `client.py` helpers exist so tests read like sentences.
- `docs/`: this file, design.md, threatmodel.md, FINDINGS.md, WORKLOG.md.
- `data/` (gitignored): sqlite db, RSA key, master key when run locally. tests use a temp dir instead.
- `attacks/`: currently empty; attack tests live in `tests/test_attacks.py` for now.

## decisions and deltas from the paper

- idp token exchange: the lab accepts a JSON body (not full OIDC discovery/forms). claims are iss, sub=agent id, aud=agent, scope=agent, act.sub=human, jti, iat, exp 15 min. the paper says the token names the human; claim names are ours.
- audience check: PyJWT is called with verify_aud off and the audience is checked by our verify functions (agent must be aud=agent; service must be aud=broker with broker:internal scope). this was needed because PyJWT raises on any aud claim when audience is not passed.
- broker: `get_token` checks cache by (agent_jti, service, scope), otherwise returns the stored access token if not near expiry, else refreshes at the vendor with rotation. cache 30 s. the cache row has human_id so revoke can clear it.
- internal token endpoint: gateway-only via service JWT minted by the mock idp with the shared service secret. it returns the vendor token with the tool's scope; a truly "narrow per request" token would need vendor-side support, so the lab reuses the short lived vendor token and documents it.
- direct exchange is not gated by profile or service mode on purpose. this mirrors the paper's wording and is the basis of finding 1.
- gateway: exposes /mcp/profile/<name> to agents. /mcp/<server> direct endpoints require the admin token (agents use profiles). profiles seeded: patch (wiki search + git recent_commits), all (everything incl evil lookup).
- gateway does not use the upstream mcp session/idle state; each call is one POST. it accepts only stateless request/response JSON-RPC in the lab. a true streamable-http session header check is not implemented.
- web transport headers: the lab servers do not validate Accept / MCP-Protocol-Version; not needed for the attacks tested.
- content controls: regex block for "confidential", email redact, ssn redact. lab stand-ins. the email regex is only run when "@" is in the text because the first version backtracked on 2 MB strings and hung the test (see WORKLOG).
- caps: buffered. soft cap returns JSON-RPC error -32001 with a "narrow the query" hint. hard cap returns a marked truncated result. streaming cut is not implemented.
- vendor token ttl 600 s; agent JWT ttl 900 s; cache 30 s; refresh skew 5 s.
- mcp mock servers do not enforce auth on initialize or tools/list (catalog metadata). tools/call requires a bearer token validated by hitting the vendor introspect endpoint, with scope per tool.
- evil server has an injection payload in its tool result (not tool description). the evil tool uses the wiki service token (scope wiki:read) so it is reachable only through the all profile.
- tests run as one session with a single temp data dir; each test uses a fresh human name so state does not collide.
- the sqlite layer uses plain sqlite3 (no ORM) so it is boring to read.

## not built / next

- sandbox egress allowlist scripts (WSL iptables) - the lab currently does not block anything.
- DPoP or mTLS binding for agent JWT or brokered tokens.
- SPIFFE/SPIRE workload identity; task-scoped capability tokens.
- streaming response cap enforcement; catalog security lint on tool descriptions; duplicate tool name confusion tests.
