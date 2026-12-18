"""JWTs: RSA key for the mock IdP, sign/verify helpers for agents and services."""
import base64
import json
import time
import uuid

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from . import config

_PRIVATE = {}


def _b64(n):
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def private_key():
    p = config.keys_dir() / "idp_private.pem"
    key = _PRIVATE.get(str(p))
    if key is not None:
        return key
    if not p.exists():
        k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        p.write_bytes(
            k.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    key = serialization.load_pem_private_key(p.read_bytes(), password=None)
    _PRIVATE[str(p)] = key
    return key


def public_jwks():
    pub = private_key().public_key().public_numbers()
    return {
        "keys": [
            {
                "kty": "RSA",
                "kid": "idp-1",
                "use": "sig",
                "alg": "RS256",
                "n": _b64(pub.n),
                "e": _b64(pub.e),
            }
        ]
    }


def sign(claims):
    return jwt.encode(claims, private_key(), algorithm="RS256", headers={"kid": "idp-1"})


def decode(token):
    """Verify our own RSA signature, issuer and exp. Raises jwt exceptions."""
    if not isinstance(token, str) or token.count(".") != 2:
        raise jwt.InvalidTokenError("not a jwt")
    head = json.loads(base64.urlsafe_b64decode(token.split(".")[0] + "==="))
    if head.get("alg") != "RS256":
        raise jwt.InvalidTokenError("alg not allowed")
    return jwt.decode(
        token,
        private_key().public_key(),
        algorithms=["RS256"],
        issuer=config.IDP_ISSUER,
        options={"require": ["exp", "iss"], "verify_aud": False},
    )


def issue_human_token(human_id):
    now = int(time.time())
    return sign(
        {
            "iss": config.IDP_ISSUER,
            "sub": human_id,
            "aud": "human",
            "scope": "human",
            "iat": now,
            "exp": now + 3600,
            "jti": uuid.uuid4().hex,
        }
    )


def issue_agent_jwt(agent_id, human_id, ttl=None):
    now = int(time.time())
    return sign(
        {
            "iss": config.IDP_ISSUER,
            "sub": agent_id,
            "aud": "agent",
            "scope": "agent",
            "act": {"sub": human_id},
            "iat": now,
            "exp": now + (ttl or config.AGENT_JWT_TTL),
            "jti": uuid.uuid4().hex,
        }
    )


def issue_service_token(name, scope="broker:internal"):
    now = int(time.time())
    return sign(
        {
            "iss": config.IDP_ISSUER,
            "sub": name,
            "aud": "broker",
            "scope": scope,
            "iat": now,
            "exp": now + 3600,
            "jti": uuid.uuid4().hex,
        }
    )


def verify_human(token):
    c = decode(token)
    if c.get("scope") != "human" or c.get("aud") != "human":
        raise jwt.InvalidTokenError("not a human token")
    return c


def verify_agent(token):
    c = decode(token)
    if c.get("aud") != "agent" or c.get("scope") != "agent":
        raise jwt.InvalidTokenError("not an agent token")
    act = c.get("act")
    if not isinstance(act, dict) or not act.get("sub"):
        raise jwt.InvalidTokenError("missing human attribution")
    if not c.get("jti"):
        raise jwt.InvalidTokenError("missing jti")
    return c


def verify_service(token, name=None):
    c = decode(token)
    if c.get("aud") != "broker" or "broker:internal" not in str(c.get("scope", "")).split():
        raise jwt.InvalidTokenError("not a service token")
    if name and c.get("sub") != name:
        raise jwt.InvalidTokenError("wrong service")
    return c


def bearer(header):
    if not header or not header.lower().startswith("bearer "):
        return None
    return header.split(" ", 1)[1].strip()
