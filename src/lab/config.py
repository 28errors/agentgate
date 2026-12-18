"""ports, urls, secrets, limits for the lab. everything is localhost."""
import os
import pathlib

REPO = pathlib.Path(__file__).resolve().parents[2]
HOST = "127.0.0.1"
PORTS = {
    "idp": 8081,
    "broker": 8082,
    "gateway": 8083,
    "vendor": 8084,
    "wiki": 8085,
    "issues": 8086,
    "git": 8087,
    "evil": 8088,
}


def url(name):
    return f"http://{HOST}:{PORTS[name]}"


IDP_ISSUER = url("idp")
CALLBACK = url("broker") + "/oauth/callback"
CLIENT_ID = "lab-broker"

ADMIN_TOKEN = os.environ.get("LAB_ADMIN_TOKEN", "lab-admin")
SERVICE_SECRET = os.environ.get("LAB_SERVICE_SECRET", "svc-secret")

AGENT_JWT_TTL = 900
CACHE_TTL = 30
REFRESH_SKEW = 5

SERVICES = {
    "wiki": {"scopes": ["wiki:read"], "default_scope": "wiki:read"},
    "issues": {"scopes": ["issues:read", "issues:write"], "default_scope": "issues:read issues:write"},
    "git": {"scopes": ["git:read"], "default_scope": "git:read"},
}


def data_dir():
    p = pathlib.Path(os.environ.get("LAB_DATA_DIR", str(REPO / "data")))
    p.mkdir(parents=True, exist_ok=True)
    return p


def keys_dir():
    p = data_dir() / "keys"
    p.mkdir(parents=True, exist_ok=True)
    return p


def db_path():
    return str(data_dir() / "lab.db")


def soft_cap():
    return int(os.environ.get("LAB_SOFT_CAP", "200000"))


def hard_cap():
    return int(os.environ.get("LAB_HARD_CAP", "2000000"))
