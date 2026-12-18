"""start all the services in one process for local poking. ctrl-c stops them."""
import pathlib
import sys
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import uvicorn  # noqa: E402

from agentgate import broker, config, db, gateway, idp, mcp_servers, vendor  # noqa: E402


def main():
    db.init_db()
    apps = [
        (idp.app, config.PORTS["idp"]),
        (vendor.app, config.PORTS["vendor"]),
        (broker.app, config.PORTS["broker"]),
        (gateway.app, config.PORTS["gateway"]),
        (mcp_servers.make_app("wiki"), config.PORTS["wiki"]),
        (mcp_servers.make_app("issues"), config.PORTS["issues"]),
        (mcp_servers.make_app("git"), config.PORTS["git"]),
        (mcp_servers.make_app("evil"), config.PORTS["evil"]),
    ]
    servers = []
    for app, port in apps:
        server = uvicorn.Server(uvicorn.Config(app, host=config.HOST, port=port, log_level="warning"))
        server.install_signal_handlers = lambda: None
        t = threading.Thread(target=server.run, daemon=True)
        t.start()
        servers.append(server)
        print(f"{app.title:20s} http://{config.HOST}:{port}")
    print("data dir:", config.data_dir())
    print("try: curl -s 'http://127.0.0.1:8081/jwks.json' | head -c 200")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        for s in servers:
            s.should_exit = True


if __name__ == "__main__":
    main()
