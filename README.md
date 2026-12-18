# agentgate

my implementation of the broker + gateway design from that roblox paper about giving ai agents access without credentials. i'm using this shape for flipmason, my ebay repricing saas, so the pricing agent only gets its pricing tools and never holds the ebay token itself.

everything here is local mocks. fake identity provider, fake oauth vendor, the broker, the gateway and four mock mcp servers (wiki, issues, git, evil). nothing touches real systems.

## run

    py -3.12 -m venv .venv
    .venv/Scripts/python -m pip install -r requirements.txt
    .venv/Scripts/python -m pytest -q

or bring the services up for poking:

    .venv/Scripts/python scripts/run_all.py

ports: idp 8081, broker 8082, gateway 8083, vendor 8084, wiki 8085, issues 8086, git 8087, evil 8088.

## pieces

- `src/agentgate/idp.py` mock identity service. hands out the agent jwt (sub = agent, act.sub = human, profile claim) and the session token it trades for.
- `src/agentgate/vendor.py` mock oauth vendor with pkce and refresh rotation, plus tiny apis.
- `src/agentgate/broker.py` oauth connect, encrypted token store, token exchange, gateway-only token endpoint, revoke and offboard.
- `src/agentgate/gateway.py` profile check, asks the broker for a token, injects it on the call to the mcp server, content filters and size caps, audit row.
- `src/agentgate/mcp_servers.py` wiki, issues, git and an evil one that returns a prompt injection payload.
- `src/agentgate/agent.py` small mcp client and a leak probe.
- `tests/` happy path and a handful of attack cases.
