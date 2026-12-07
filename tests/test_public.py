"""Public acceptance tests for the Cassandra SASL plain and role authorization exercise."""

from __future__ import annotations

import base64
import hashlib

import pytest

from cassandraauth import (
    STAGES,
    audit,
    authenticate,
    authorize,
    parse_token,
    profile,
    resolve_roles,
    run_auth,
)

PASSWORD = "s3cret"
VERIFIER = hashlib.sha256(PASSWORD.encode()).hexdigest()
MAPPING = {
    "app_writer": ["data_writer"],
    "data_writer": ["reader"],
    "reader": [],
    "ops": [],
    "superuser": [],
}
GRANTS = {
    "reader": [{"permission": "SELECT", "keyspace": "shop", "table": None}],
    "data_writer": [{"permission": "MODIFY", "keyspace": "shop", "table": None}],
}


def token(user="alice", password=PASSWORD, authzid=""):
    raw = (authzid.encode("ascii") + b"\x00" + user.encode("ascii") + b"\x00" + password.encode("ascii"))
    return base64.b64encode(raw).decode("ascii").rstrip("=")


def account(roles=("app_writer",), verifier=VERIFIER):
    return {"roles": list(roles), "verifier": verifier}


def request(permission="SELECT", keyspace="shop", table="orders"):
    return {"permission": permission, "keyspace": keyspace, "table": table}


def bundle(**changes):
    base = {
        "token": token(),
        "account": account(),
        "mapping": {name: list(items) for name, items in MAPPING.items()},
        "grants": {name: [dict(rule) for rule in rules] for name, rules in GRANTS.items()},
        "request": request(),
    }
    base.update(changes)
    return base


def test_profile_and_token_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["permissions"][0] == "ALL" and front["superuser"] == "superuser"
    assert front["max_roles"] == 8 and front["max_token"] == 512

    parsed = parse_token(token())
    assert parsed["stage"] == "parse" and parsed["stages"] == ["parse"]
    assert parsed["user"] == "alice" and parsed["password"] == PASSWORD

    with pytest.raises(ValueError):
        parse_token(token(user="Alice"))
    with pytest.raises(ValueError):
        parse_token(base64.b64encode(b"\x00alice\x00").decode())
    with pytest.raises(ValueError):
        parse_token("not base64!")


def test_token_authorization_id_and_password_bounds():
    with pytest.raises(ValueError):
        parse_token(token(authzid="a=admin"))
    with pytest.raises(ValueError):
        parse_token(token(password="p" * 257))
    assert parse_token(token(password="p" * 256))["user"] == "alice"
    assert parse_token(token(password="~"))["stage"] == "parse"


def test_authentication_uses_stored_verifier():
    parsed = parse_token(token())
    good = authenticate(parsed, account())
    assert good["state"] == "authenticated" and good["stage"] == "authenticate"
    assert good["roles"] == ["app_writer"]

    wrong = authenticate(parsed, account(verifier=hashlib.sha256(b"other").hexdigest()))
    assert wrong["state"] == "rejected" and wrong["reason"] == "bad_credentials"
    assert wrong["stages"] == ["parse", "authenticate"] and wrong["audit"] == []


def test_role_closure_and_sorted_audit():
    parsed = parse_token(token())
    authenticated = authenticate(parsed, account())
    resolved = resolve_roles(authenticated, MAPPING)
    assert resolved["state"] == "resolved" and resolved["stages"] == list(STAGES[:3])
    assert "reader" in resolved["roles"] and "app_writer" in resolved["roles"]
    assert len(resolved["roles"]) == 3

    out = run_auth(bundle())
    assert out["state"] == "authorized" and out["stage"] == "audit"
    assert out["audit"][0]["roles"] == ["app_writer", "data_writer", "reader"]
    assert out["audit"][0]["resource"] == "shop.orders"
    assert out["audit"][0]["granted_by"] == "reader"

    shuffled = audit(
        {
            "state": "authorized",
            "stage": "authorize",
            "stages": list(STAGES[:4]),
            "user": "alice",
            "roles": ["reader", "app_writer"],
            "matched": {"role": "reader", "permission": "SELECT", "keyspace": None, "table": None},
            "permission": "SELECT",
            "keyspace": None,
            "table": None,
            "audit": [],
        }
    )
    assert shuffled["audit"][0]["roles"] == ["app_writer", "reader"]


def test_permission_and_resource_coverage():
    resolved = resolve_roles(authenticate(parse_token(token()), account()), MAPPING)
    assert resolved["roles"] == ["reader", "data_writer", "app_writer"]

    by_table = authorize(
        resolved,
        {"reader": [{"permission": "SELECT", "keyspace": "shop", "table": "orders"}]},
        request(table="orders"),
    )
    assert by_table["matched"]["table"] == "orders"

    by_keyspace = authorize(resolved, GRANTS, request(table="orders"))
    assert by_keyspace["state"] == "authorized"
    assert by_keyspace["matched"]["keyspace"] == "shop"

    modifies = authorize(resolved, GRANTS, request(permission="INSERT", table="orders"))
    assert modifies["state"] == "authorized"

    denied = authorize(resolved, GRANTS, request(keyspace="other"))
    assert denied["reason"] == "not_authorized" and denied["audit"] == []
    assert denied["stages"] == list(STAGES[:4])