"""Cassandra SASL PLAIN login and role based authorization: parse to audit."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re

ERROR = "invalid cassandra auth"
STAGES = ("parse", "authenticate", "resolve", "authorize", "audit")
PERMISSIONS = ("ALL", "SELECT", "MODIFY", "CREATE", "DROP", "ALTER", "AUTHORIZE", "INSERT", "UPDATE", "DELETE")
IMPLIED = {
    "ALL": {
        "SELECT",
        "MODIFY",
        "CREATE",
        "DROP",
        "ALTER",
        "AUTHORIZE",
        "INSERT",
        "UPDATE",
        "DELETE",
    },
    "MODIFY": {"INSERT", "UPDATE", "DELETE"},
}
SUPERUSER = "superuser"
MIN_TOKEN = 4
MAX_TOKEN = 512
MAX_PASSWORD = 256
MAX_ROLES = 8
MAX_GRANTS = 32
MAX_MAPPING = 64
MAX_DEPTH = 64
ROLE = re.compile(r"^[a-z][a-z0-9_]{0,47}$")
KEYSPACE = re.compile(r"^[a-z][a-z0-9_]{0,47}$")
TABLE = re.compile(r"^[a-z][a-z0-9_]{0,47}$")
VERIFIER = re.compile(r"^[0-9a-f]{64}$")
B64 = re.compile(r"^[A-Za-z0-9+/]+$")
GRANT_KEYS = ("permission", "keyspace", "table")
REQUEST_KEYS = ("permission", "keyspace", "table")
ACCOUNT_KEYS = ("roles", "verifier")
BUNDLE_KEYS = ("token", "account", "mapping", "grants", "request")


def _fail():
    raise ValueError(ERROR)


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        _fail()
    return value


def _mapping(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _b64(value, low, high):
    if not isinstance(value, str) or B64.fullmatch(value) is None:
        _fail()
    try:
        encoded = value.encode("ascii")
        padded = encoded + b"=" * (-len(encoded) % 4)
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        _fail()
    # The token uses the unpadded standard encoding: any padding or
    # non-canonical spelling is rejected by an exact round-trip comparison.
    if base64.b64encode(raw).decode("ascii").rstrip("=") != value:
        _fail()
    if not low <= len(raw) <= high:
        _fail()
    return raw


def profile():
    """Report the permission vocabulary and the authorization budgets."""
    return {
        "stages": list(STAGES),
        "permissions": list(PERMISSIONS),
        "implied": {name: sorted(items) for name, items in IMPLIED.items()},
        "superuser": SUPERUSER,
        "max_roles": MAX_ROLES,
        "max_token": MAX_TOKEN,
        "max_mapping": MAX_MAPPING,
    }


def _rejected(stage, reason, user=None, roles=None):
    index = STAGES.index(stage)
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: index + 1]),
        "reason": reason,
        "user": user,
        "roles": list(roles or []),
        "matched": None,
        "audit": [],
    }


def parse_token(token):
    """Split the SASL PLAIN token into the authorization id, role and password."""
    raw = _b64(token, MIN_TOKEN, MAX_TOKEN)
    fields = raw.split(b"\x00")
    if len(fields) != 3:
        _fail()
    authzid, user, password = fields
    if authzid:
        _fail()
    try:
        name = user.decode("ascii")
        secret = password.decode("ascii")
    except UnicodeDecodeError:
        _fail()
    if ROLE.match(name) is None:
        _fail()
    if not 1 <= len(secret) <= MAX_PASSWORD:
        _fail()
    if any(char < " " or char > "~" for char in secret):
        _fail()
    return {
        "stage": "parse",
        "stages": [STAGES[0]],
        "user": name,
        "password": secret,
        "roles": [],
        "matched": None,
        "audit": [],
    }


def authenticate(parsed, account):
    """Compare the SASL PLAIN password with the stored verifier."""
    if parsed.get("stage") != "parse":
        return parsed
    _mapping(account, ACCOUNT_KEYS)
    roles = account["roles"]
    if not isinstance(roles, list) or not 1 <= len(roles) <= MAX_ROLES:
        _fail()
    for role in roles:
        if not isinstance(role, str) or ROLE.match(role) is None:
            _fail()
    if len(set(roles)) != len(roles):
        _fail()
    verifier = account["verifier"]
    if not isinstance(verifier, str) or VERIFIER.match(verifier) is None:
        _fail()
    digest = hashlib.sha256(parsed["password"].encode("ascii")).hexdigest()
    if not hmac.compare_digest(digest, verifier):
        return _rejected("authenticate", "bad_credentials", parsed["user"])
    return {
        "state": "authenticated",
        "stage": "authenticate",
        "stages": list(STAGES[:2]),
        "user": parsed["user"],
        "roles": list(roles),
        "matched": None,
        "audit": [],
    }


def resolve_roles(authenticated, mapping):
    """Expand the granted role graph, rejecting cycles and unknown roles."""
    if authenticated.get("stage") != "authenticate":
        return authenticated
    if not isinstance(mapping, dict) or not 1 <= len(mapping) <= MAX_MAPPING:
        _fail()
    edges = {}
    for role, granted in mapping.items():
        if not isinstance(role, str) or ROLE.match(role) is None:
            _fail()
        if not isinstance(granted, list) or len(granted) > MAX_ROLES:
            _fail()
        for item in granted:
            if not isinstance(item, str) or ROLE.match(item) is None:
                _fail()
        edges[role] = list(granted)
    for role, granted in edges.items():
        for item in granted:
            if item not in edges:
                _fail()
            if item == role:
                _fail()
    order = []

    def _walk(role, path):
        if role in path:
            # Reaching the same role twice along one path is a cycle;
            # revisiting it through a different path is allowed.
            _fail()
        if role in order:
            return
        if len(path) >= MAX_DEPTH:
            _fail()
        path.add(role)
        for item in edges[role]:
            _walk(item, path)
        path.discard(role)
        order.append(role)

    for start in authenticated["roles"]:
        if start not in edges:
            _fail()
        _walk(start, set())
    return {
        "state": "resolved",
        "stage": "resolve",
        "stages": list(STAGES[:3]),
        "user": authenticated["user"],
        "roles": order,
        "matched": None,
        "audit": [],
    }


def _rule(value):
    _mapping(value, GRANT_KEYS)
    if value["permission"] not in PERMISSIONS:
        _fail()
    keyspace = value["keyspace"]
    table = value["table"]
    if keyspace is not None:
        if not isinstance(keyspace, str) or KEYSPACE.match(keyspace) is None:
            _fail()
    if table is not None:
        if keyspace is None:
            _fail()
        if not isinstance(table, str) or TABLE.match(table) is None:
            _fail()
    return {"permission": value["permission"], "keyspace": keyspace, "table": table}


def _covers(rule, permission, keyspace, table):
    if permission != rule["permission"] and permission not in IMPLIED.get(rule["permission"], set()):
        return False
    # All-keyspaces grant: covers every keyspace and table.
    if rule["keyspace"] is None:
        return True
    if rule["keyspace"] != keyspace:
        return False
    # Keyspace-level grant: covers every table underneath the keyspace,
    # including keyspace-scoped requests (table is None).
    if rule["table"] is None:
        return True
    # Table-level grant matches only that one table; it never covers
    # a whole-keyspace request.
    return table is not None and rule["table"] == table


def authorize(resolved, grants, request):
    """Match the requested permission and resource against the granted rules."""
    if resolved.get("stage") != "resolve":
        return resolved
    if not isinstance(grants, dict):
        _fail()
    _mapping(request, REQUEST_KEYS)
    permission = request["permission"]
    if permission not in PERMISSIONS:
        _fail()
    keyspace = request["keyspace"]
    table = request["table"]
    if keyspace is not None and (not isinstance(keyspace, str) or KEYSPACE.match(keyspace) is None):
        _fail()
    if table is not None:
        if keyspace is None:
            _fail()
        if not isinstance(table, str) or TABLE.match(table) is None:
            _fail()
    matched = None
    for role in resolved["roles"]:
        rules = grants.get(role, [])
        if not isinstance(rules, list) or len(rules) > MAX_GRANTS:
            _fail()
        for raw in rules:
            rule = _rule(raw)
            if _covers(rule, permission, keyspace, table):
                matched = {
                    "role": role,
                    "permission": rule["permission"],
                    "keyspace": rule["keyspace"],
                    "table": rule["table"],
                }
                break
        if matched is not None:
            break
    if matched is None and SUPERUSER in resolved["roles"]:
        matched = {"role": SUPERUSER, "permission": "ALL", "keyspace": None, "table": None}
    if matched is None:
        return _rejected("authorize", "not_authorized", resolved["user"], resolved["roles"])
    return {
        "state": "authorized",
        "stage": "authorize",
        "stages": list(STAGES[:4]),
        "user": resolved["user"],
        "roles": list(resolved["roles"]),
        "matched": matched,
        "permission": permission,
        "keyspace": keyspace,
        "table": table,
        "audit": [],
    }


def audit(authorized):
    """Emit the audit record for an authorized request."""
    if authorized.get("state") != "authorized":
        return authorized
    role_items = sorted(authorized["roles"])
    resource = "ALL KEYSPACES"
    if authorized["keyspace"] is not None:
        resource = authorized["keyspace"]
        if authorized["table"] is not None:
            resource = "%s.%s" % (authorized["keyspace"], authorized["table"])
    state = dict(authorized)
    state["stage"] = "audit"
    state["stages"] = list(STAGES)
    state["audit"] = [
        {
            "user": authorized["user"],
            "roles": role_items,
            "permission": authorized["permission"],
            "resource": resource,
            "granted_by": authorized["matched"]["role"],
            "granted_permission": authorized["matched"]["permission"],
        }
    ]
    return state


def run_auth(bundle):
    """Drive parse, authenticate, resolve, authorize and audit with rollback."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("parse", "malformed_bundle")
    try:
        parsed = parse_token(bundle["token"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("parse", "malformed_token")
    try:
        authenticated = authenticate(parsed, bundle["account"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("authenticate", "malformed_account", parsed["user"])
    if authenticated.get("state") != "authenticated":
        return authenticated
    try:
        resolved = resolve_roles(authenticated, bundle["mapping"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("resolve", "unresolved_roles", parsed["user"])
    try:
        authorized = authorize(resolved, bundle["grants"], bundle["request"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("authorize", "malformed_request", parsed["user"], resolved["roles"])
    if authorized.get("state") != "authorized":
        return authorized
    return audit(authorized)