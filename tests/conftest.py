import os
import pathlib
import socket
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
os.environ["AGENTGATE_DATA"] = tempfile.mkdtemp(prefix="agentgate-test-")
os.environ["ADMIN_TOKEN"] = "dev-admin-token"
os.environ["SERVICE_SECRET"] = "dev-service-secret"
os.environ["SOFT_CAP"] = "200000"
os.environ["HARD_CAP"] = "2000000"

import pytest  # noqa: E402
import uvicorn  # noqa: E402


def _wait(port, timeout=20):
    t0 = time.time()
    while time.time() - t0 < timeout:
        with socket.socket() as s:
            s.settimeout(0.2)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open")


@pytest.fixture(scope="session", autouse=True)
def services():
    from agentgate import broker, config, db, gateway, idp, mcp_servers, vendor

    dbf = pathlib.Path(config.db_path())
    if dbf.exists():
        dbf.unlink()
    db.init_db()
    apps = [
        (idp.app, "idp"),
        (vendor.app, "vendor"),
        (broker.app, "broker"),
        (gateway.app, "gateway"),
        (mcp_servers.make_app("wiki"), "wiki"),
        (mcp_servers.make_app("issues"), "issues"),
        (mcp_servers.make_app("git"), "git"),
        (mcp_servers.make_app("evil"), "evil"),
    ]
    servers = []
    for app, name in apps:
        port = config.PORTS[name]
        srv = uvicorn.Server(uvicorn.Config(app, host=config.HOST, port=port, log_level="error"))
        srv.install_signal_handlers = lambda: None
        threading.Thread(target=srv.run, daemon=True).start()
        servers.append(srv)
    for name in config.PORTS:
        _wait(config.PORTS[name])
    yield
    for s in servers:
        s.should_exit = True
