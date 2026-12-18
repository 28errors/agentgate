# worklog

## 2026-12-18

built the lab from DESIGN.md in one pass. tests: 18 passed.

done:
- mock idp with RSA jwks, human session tokens, token exchange (agent JWT with act.sub human), sandbox bootstrap env with only AGENT_JWT, coder style github session exchange, service tokens.
- mock vendor with PKCE authorize/token, refresh rotation that kills the family on replay, introspect, revoke, wiki/issues/git apis, github session mock.
- credential broker: oauth seed (connect + callback storing encrypted tokens), token/exchange (cache, refresh rotation), gateway-only internal/token, admin revoke/offboard.
- mcp gateway: profile scoped tools/list, tools/call with broker-injected Authorization, content controls, soft and hard response caps, audit rows, admin-only direct server endpoint.
- 4 mock mcp servers: wiki, issues, git, evil (tool result prompt injection payload, plus /_steal receiver).
- tests: 11 golden path + 7 attack tests.
- docs: README, FINDINGS, THREATMODEL, NOTES, WORKLOG.

things that broke and got fixed:
- PyJWT raised InvalidAudienceError on every token because aud was in claims and no audience was passed to decode. fix: verify_aud False in options, then check aud in verify_agent / verify_service by hand.
- test_response_caps hung the pytest process. faulthandler showed the frame inside gateway._apply_controls running re.sub for the email pattern on a 2.1 MB string of "B"s: the pattern backtracks quadratically when no "@" exists. fix: precompile the regexes and only run the email sub if "@" is in the text, ssn sub if "-" is in the text. test run went from hanging to 37 s for the whole suite.
- full test run prints dots then hangs when a test loops on the regex; no servers were left behind after adding the guard.

next:
- write the egress allowlist script for WSL.
- try streaming cap bypass and catalog poisoning tests.
- add DPoP-bound brokered tokens as an experiment and compare replay before/after.
