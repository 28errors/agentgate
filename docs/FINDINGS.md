# findings from the lab rebuild

date: 2026-12-18. subjects: the design in "How Roblox Gives AI Agents Access Without Giving Them Credentials" (Judge, Datta, Alomari, Grinstead) as rebuilt in this repo.

how to read this: these are results from an independent local rebuild with mock components. they are design-level observations and questions about the published design. they are not claims about Roblox's production system, which was not touched. where the paper leaves a detail open, the lab had to pick something, and the finding says which pick it depends on.

## finding 1 (design question): broker direct exchange ignores profile and service mode

test: `tests/test_attacks.py::test_design_gap_broker_exchange_ignores_profile`

what happens: an agent started with the `patch` profile (wiki search and git recent_commits only) is correctly refused the `issues` tools through the gateway: `error -32602 tool not in profile`. then the same agent calls `POST /broker/token/exchange {"service": "issues"}` with its agent JWT and gets `{"status":"ok","access_token":"vsa_..."}`. that token works against the vendor issues API directly.

why it matters: the paper says "any agent acting on a user's behalf can request an access token by calling the broker with its identity token and a service name." if the real broker also lets any of the human's agents exchange for any connected service, then profiles only scope the gateway path and are not a complete least-privilege control for the brokering path.

question for the team: does the real broker check agent profile / allowed services / a per-agent scope on `/token/exchange` before returning a token? the lab's default follows the paper text and does not.

possible fix: gate the direct exchange by agent identity scopes (mint agent tokens with allowed services or profile ids), and only allow services configured for brokering mode.

## finding 2: the agent JWT is a bearer key to the broker until it expires

test: `tests/test_attacks.py::test_design_gap_agent_jwt_is_a_bearer_key_to_broker`

what happens: an agent JWT was taken from the sandbox env (as a prompt-injection exfil would take it), then used from a separate HTTP client (standing in for another process) to call `/token/exchange` for a connected service. it works. the JWT lives 15 minutes.

prompt-injection part: `test_evil_tool_result_is_prompt_injection_and_agent_has_no_vendor_creds` shows the sandbox env holds only `AGENT_JWT` (no vendor creds) and an evil tool result carries text telling the agent to send its JWT to an attacker URL. credential injection stops vendor cred theft, as the paper argues, but the identity token itself is still exfiltratable and usable anywhere the broker is reachable while it is alive.

question for the team: is the agent JWT sender-constrained (DPoP/mTLS), or bound to the sandbox network path, in the real system? the paper does not say.

possible fix: bind agent tokens to the workload (DPoP or mTLS) and/or shorten ttl, and treat the identity token as a secret in the sandbox threat model.

## finding 3: a brokered vendor token still works after a broker revoke

test: `tests/test_attacks.py::test_brokered_token_still_works_after_broker_revoke`

what happens: agent exchanges for an issues token (brokering). an admin revokes the human's issues connection (`POST /admin/revoke`). a further `/token/exchange` now says needs_connection (correct), but the already issued vendor token still returns 200 from the vendor issues API. in the lab the vendor token ttl is 600 s. the paper notes brokered tokens are bearer tokens: "if it leaks, it works until it expires. Short lifetimes bound that window rather than closing it."

why it matters: the paper's revocation claim ("cuts off every agent acting for that user") holds for new token requests through the broker and gateway. it does not reach tokens that were already handed out via brokering, unless the broker also revokes them at the vendor or the ttl is short enough for the risk.

possible fix: call the vendor revoke endpoint on `/admin/revoke` for stored tokens per service, or keep brokering strictly to short ttl services and document the window.

## what held up in the rebuild (good)

- bad tokens rejected: missing token, alg none, expired, wrong audience, missing act claim (401). test: `test_bad_tokens_rejected`
- profile scope enforced on the gateway: tools/list only shows profile tools; tools/call for a tool outside the profile returns -32602. test: `test_oauth_seed_and_profile_tools_list`, finding 1 test
- injection: upstream receives the broker token (`vsa_...`), never the agent JWT; an agent-supplied Authorization header is not forwarded. tests: `test_upstream_received_broker_token_not_agent_jwt`
- needs_connection: when the human has not connected a service, no token is returned; a connect URL comes back instead and the gateway surfaces it as a tool error. test: `test_needs_connection_when_no_oauth_seed`
- content controls: page with "confidential" is replaced with "[blocked by content policy]"; email and SSN patterns are redacted. test: `test_content_controls_block_and_redact`
- response caps: soft cap returns a tool error with a narrowing hint; hard cap returns a truncated marked response. test: `test_response_caps`
- refresh rotation: replaying an old refresh token is rejected and kills the whole family (new access token becomes inactive). test: `test_refresh_replay_kills_family`
- audit: rows include human id, agent id, tool, service, decision, bytes, latency; no token values. test: `test_audit_has_no_credential_values` and `test_injection_call_works_and_audit_row_has_human`
- direct per-backend gateway endpoint is admin only; agents must use profile endpoints. test: `test_direct_server_endpoint_is_admin_only_for_agents`
- sandbox env contains only AGENT_JWT. test: `test_agent_jwt_claims_and_env_has_only_identity`
- coder style path: mock github session token -> agent JWT with human attribution. test: `test_coder_github_session_path`

## not tested yet / future

- streaming enforcement of caps (this lab buffers responses, so a streamed response cap bypass was not tested)
- DPoP-bound brokered tokens, SPIFFE/SPIRE workload identity, task-scoped tokens
- cross-user cache confusion (the lab cache key includes agent jti; no multi-tenant sharing bugs found because of the key, but no adversarial test on shared agent identity either)
- egress allowlist (not enforced in code yet, see docs/NOTES.md)
