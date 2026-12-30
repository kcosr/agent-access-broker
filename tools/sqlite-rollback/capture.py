"""Read the two managed Broker contracts through loopback management HTTP."""

from collections import Counter
from hashlib import sha256
from http.client import HTTPConnection
import json
import os
import re
import stat
from urllib.parse import quote
from uuid import uuid4


class Blocked(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Blocked(message)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(value):
    return sha256(encode(value)).hexdigest()


def decode(raw):
    def unique(items):
        result = dict(items)
        require(len(items) == len(result), "duplicate JSON key")
        return result

    return json.loads(raw, object_pairs_hook=unique)


def private(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and info.st_nlink == 1 and not info.st_mode & 0o077,
                "expected a private, owned regular file")
        return stream.read()


def segment(name):
    require(isinstance(name, str) and name and name not in (".", "..")
            and "/" not in name and "\\" not in name, "unsafe identifier")
    return quote(name, safe="")


class Broker:
    def __init__(self, port, token_file):
        require(0 < port < 65536, "invalid port")
        self.port = port
        self.token = private(token_file).decode("ascii").strip()
        require(self.token and self.token.isprintable() and " " not in self.token,
                "invalid token file")
        self.actor = None

    def __call__(self, path, body=None, method="GET"):
        # Never follow redirects, use ambient proxies or retry uncertain writes.
        conn = HTTPConnection("127.0.0.1", self.port, timeout=30)
        request = str(uuid4())
        try:
            conn.request(method, "/v1/admin/" + path, None if body is None else encode(body), {
                "Authorization": "Bearer " + self.token, "Content-Type": "application/json",
                "X-Agent-Access-Request-Id": request,
            })
            reply = conn.getresponse()
            raw = reply.read()
            if reply.status != 200:
                # Only the fixed machine-readable identifiers are safe diagnostics.
                reason = ""
                try:
                    error = decode(raw)
                    code, bid = error["reasonCode"], error["brokerRequestId"]
                    if re.fullmatch(r"[a-z_0-9]{1,80}", code) and re.fullmatch(r"[a-f0-9-]{36}", bid):
                        reason = f" {code} broker request {bid}"
                except (ValueError, TypeError, KeyError, Blocked):
                    pass
                raise Blocked(f"{method} {path} HTTP {reply.status} request {request}{reason}")
            envelope = decode(raw)
            require(envelope["ok"] is True and envelope["requestId"] == request,
                    "management request failed or mismatched")
            if self.actor is None:
                self.actor = envelope["principal"]
            require(self.actor == envelope["principal"], "management actor changed")
            return envelope["result"]
        finally:
            conn.close()


def pick(row, fields):
    return {key: row[key] for key in fields.split()}


def index(rows, key):
    require(type(rows) is list, f"expected list for {key}")
    result = {row[key]: row for row in rows}
    require(len(rows) == len(result), f"duplicate {key}")
    for name in result:
        segment(name)
    return result


GRANT = "subjects service executionContexts actions resources credentialMode priority status"
RESOURCE = "resourceType selector allowedExecutionContexts enabled"
RESOURCE_GROUP = "name includedResourceIds excludedResourceIds"
ACCESS = "role selfServiceEnabled agentTokenIssuance accessKeyTypes"
GROUP = "status autoEnrollNewMicrosoftUsers agentTokenIssuance accessKeyTypes"
RIGHT = "principalId right service credentialName expiresAt"
POSTGRES = "0d9db9ebb46c53dd576c6803f61e8a37d5fa21a39dbe9c996d51efdfa6806309"
SQLITE = "6c0a87aede3ad6c5c7709c1d6504549a9358852f2fa2b4305622bdd438eacd80"


def preview(api, path, contexts, generation):
    projections = {}
    for read_only in (False, True):
        result = api(path + "/agent-token-effective-access", {
            "readOnly": read_only, "allowedExecutionContexts": contexts,
        }, "POST")
        rows = result["access"]
        require(result["policyGeneration"] == generation and type(rows) is list
                and all(r.get("projectionStatus", "complete") == "complete" for r in rows),
                f"incomplete or stale access preview for {path}")
        projections["readOnly" if read_only else "full"] = digest(sorted(rows, key=encode))
    return projections


def catalog(api, export, name, route, fields):
    records = index(api("policy/" + route), "id")
    definitions = index(export[name], "id")
    require(records.keys() == definitions.keys(), "incomplete " + name)
    for key, row in records.items():
        definition = definitions[key]
        require(pick(definition, fields) == pick(row, fields), "inconsistent " + name)
        require(not definition.keys() - set(fields.split()) - {"id", "browserUrl", "displayName"},
                "unknown catalog fields")
    return {k: pick(r, fields) for k, r in records.items()}, records


def import_contract(row):
    # Ignore server-assigned versions and audit fields, including those on actions.
    contract = {
        **pick(row, "definition status credentialInputs"),
        "document": row["document"]["sha256"] if "document" in row else None,
        "actions": sorted((pick(a, "definition status") for a in row["actions"]), key=encode),
        "acceptedMetadata": row.get("acceptedMetadata"),
    }
    return {"adapter": row["definition"]["adapterKind"], "digest": digest(contract)}


def login_contract(methods):
    result = []
    for row in methods:
        record = pick(row, "method status mustChangePassword")
        if row["method"] == "oidc":
            record["oidc"] = pick(row["oidc"], "provider tenantId userObjectId")
        else:
            require(row["method"] == "local_password", "unsupported login method")
        result.append(record)
    return sorted(result, key=encode)


def capture(api, sqlite_path=None):
    store = api("store/status")
    if sqlite_path is None:
        require("path" not in store and store["location"]["type"] == "postgresql",
                "expected PostgreSQL source")
        require(store["schemaChecksum"] == POSTGRES, "unsupported PostgreSQL schema checksum")
    else:
        require(os.path.isabs(sqlite_path) and store.get("path") == sqlite_path
                and "location" not in store and store["schemaChecksum"] == SQLITE
                and store["schemaVersion"] == "046_microsoft_membership_lifetime",
                "wrong SQLite copy or schema")
    status = api("policy/status")
    require(status["managementScope"] == {"kind": "global"}
            and status["identityAuthority"] == status["policyAuthority"] == "managed"
            and status["defaultDecision"] == "deny", "need global managed policy and identity")
    export = api("policy/grants/export")
    generation = status["policyGeneration"]
    grants = index(export["grants"], "grantId")
    for row in grants.values():
        require(set(row) == set((GRANT + " grantId grantOrder version description createdAt createdBy "
                                 "updatedAt updatedBy disabledAt deletedAt").split()),
                "unrecognized grant contract")
    counts = Counter(r["status"] for r in grants.values())
    require(export["policyAuthority"] == "managed" and generation == export["policyGeneration"]
            and set(counts) <= {"active", "deleted", "disabled"}
            and status["counts"] == {s: counts[s] for s in ("active", "disabled", "deleted")},
            "incomplete policy export")
    resources, rr = catalog(api, export, "resources", "resources", RESOURCE)
    groups, rg = catalog(api, export, "resourceGroups", "resource-groups", RESOURCE_GROUP)
    policy = api("policy/catalog")
    require(all(index(policy[k], "id") == index(export[k], "id")
                for k in ("resources", "resourceGroups")), "published catalog differs")
    contexts = policy["executionContexts"]
    imports = api("imports")["services"]
    contracts = {r["definition"]["service"]: import_contract(r) for r in imports}
    require(len(contracts) == len(imports), "duplicate import")
    people = index(api("principals"), "principalId")
    teams = index(api("groups"), "groupId")
    rights = index(api("rights"), "rightId")
    for name, rows in (("principals", people), ("groups", teams), ("rights", rights)):
        require(len(rows) == store[name], "incomplete " + name)
    versions = {name: {k: r["version"] for k, r in rows.items()}
                for name, rows in (("grants", grants), ("resources", rr), ("resourceGroups", rg))}
    order = sorted(grants, key=lambda g: grants[g]["grantOrder"])
    require(len(set(g["grantOrder"] for g in grants.values())) == len(order), "duplicate grant order")
    # Keep policy fields. Exclude free text, login identifiers, URLs, secrets and provider payloads.
    # Present identifiers for manual disposal. Never capture names, scopes, arbitrary
    # credential metadata, token values, usage timestamps or OAuth account details.
    tokens = index(api("tokens"), "tokenId") if sqlite_path else {}
    credentials = index(api("credentials"), "credentialId") if sqlite_path else {}
    state = {
        "tokens": {k: pick(row, "principalId tokenClass browserSession pausedAt expiresAt")
                   for k, row in tokens.items() if row["revokedAt"] is None},
        "credentials": {k: pick(row, "ownerPrincipal service status updatedAt")
                        for k, row in credentials.items()},
        "oauth": {},
        "store": pick(store, "schemaChecksum schemaVersion")
                 | ({"path": sqlite_path, **pick(store, "brokerTokens credentials")}
                    if sqlite_path else {"deployment": store["location"]["deploymentId"]}),
        "configGeneration": status["configGeneration"], "generation": generation,
        "contexts": contexts, "imports": contracts,
        "services": {k: digest(v) for k, v in index(policy["services"], "service").items()},
        "subjects": {}, "usernames": {}, "applications": {},
        "versions": versions, "order": order, "resources": resources, "resourceGroups": groups,
        "attributes": {k: row["configuredAttributes"] for k, row in rr.items() if row["configuredAttributes"]},
        "grants": {k: pick(row, GRANT) for k, row in grants.items()},
        "principals": {}, "groups": {k: pick(row, GROUP) for k, row in teams.items()},
        "members": {}, "limits": {}, "managers": {}, "identity": {}, "previews": {},
        "rights": {k: pick(row, RIGHT + " revokedAt") for k, row in rights.items()},
        "created": {p: r["createdAt"] for p, r in people.items()},
        "mappings": {}, "external": {}, "manual": {},
    }
    require(all(row["resourceScopeJson"] is None for row in rights.values()), "unsupported right scope")
    managers = index(api("policy/service-managers"), "assignmentId")
    for row in managers.values():
        state["managers"].setdefault(row["principalId"], []).append(row["service"])
    for services in state["managers"].values():
        services.sort()
    for group, row in teams.items():
        path = "groups/" + segment(group)
        mappings = api(path + "/external-group-bindings")
        if mappings or row["linked"]:
            state["mappings"][group] = digest(mappings)
        members = index(api(path + "/members"), "principalId")
        require(len(members) == row["memberCount"] and members.keys() <= people.keys(),
                "incomplete group members")
        state["members"][group] = sorted(p for p, member in members.items()
                                         if member["membership"]["local"] is not None)
        require(len(state["members"][group]) == row["localMemberCount"], "missing local membership")
        for person, member in members.items():
            if member["membership"]["source"] != "local":
                state["external"].setdefault(group, []).append(person)
    for person, row in people.items():
        path = "principals/" + segment(person)
        detail = api(path)
        require(detail["principalId"] == person and detail["status"] == row["status"],
                "principal changed")
        local = sorted(m["groupId"] for m in detail["groupMemberships"] if m["local"] is not None)
        require(local == sorted(g for g, ids in state["members"].items() if person in ids),
                "inconsistent local membership")
        state["principals"][person] = pick(detail, "kind status " + ACCESS)
        state["limits"][person] = {k: pick(v, "source requests windowSeconds")
                                   for k, v in index(api(path + "/service-limits"), "service").items()}
        if row["externalSubject"]:
            state["subjects"][person] = digest(row["externalSubject"])
        if row["kind"] in ("user", "service_account"):
            username = detail["accountUsername"]
            if username["name"]:
                state["usernames"][person] = {
                    "name": digest(username["name"]["accountUsername"]), "state": username["state"],
                }
        if row["status"] == "active":
            state["previews"][person] = preview(api, path, contexts["allowedValues"], generation)
        if row["kind"] == "user":
            registrations = api(path + "/oauth/connections") if sqlite_path else []
            if registrations:
                state["oauth"][person] = {r["registration"]: pick(r, "canDisconnect remoteRevocation")
                                          for r in registrations}
            gate = api(path + "/identity-access")
            token = api(path + "/identity-token")
            state["identity"][person] = {
                "paused": gate["paused"], "version": gate["version"],
                **pick(token, "configured enabled readOnly revision"),
            }
            manual = {"signIn": pick(row["signInMethods"], "localPassword microsoft"),
                      "blocked": row["microsoftBlockedAt"] is not None,
                      "liftsDisable": detail["microsoftLiftsDisable"] if row["microsoftBlockedAt"] else False}
            bindings = api(path + "/identity-bindings")["bindings"]
            apps = api(path + "/application-access")["access"]
            if apps and sqlite_path:
                state["applications"][person] = {r["applicationId"]: pick(r, "connected liveTokenCount")
                                                  for r in apps}
            enrollment = row["microsoftEnrollment"]
            methods = login_contract(api(path + "/login-methods"))
            manual["mustChangePassword"] = any(m["method"] == "local_password" and m["mustChangePassword"]
                                               for m in methods)
            for key, value in (
                ("bindings", sorted((pick(r, "namespace username enabled readOnly") for r in bindings), key=encode)),
                ("applications", sorted((pick(r, "applicationId enabled readOnly") for r in apps), key=encode)),
                ("microsoftLink", [m for m in methods if m["method"] == "oidc"]),
                ("enrollment", pick(enrollment, "tenantId matchEmail") if enrollment else None),
            ):
                if value:
                    manual[key] = digest(value)
            state["manual"][person] = manual
    for members in state["external"].values():
        members.sort()
    require(api("policy/status") == status, "policy changed during capture")
    return state


def unchanged(before, after, message):
    changed = sorted(k for k in before.keys() | after.keys() if encode(before.get(k)) != encode(after.get(k)))
    require(not changed, message + " (" + ", ".join(changed) + ")")


def stable(api, sqlite_path=None):
    side = "SQLite" if sqlite_path else "PostgreSQL"
    try:
        state = capture(api, sqlite_path)
        unchanged(state, capture(api, sqlite_path), side + " changed during capture")
    except (KeyError, ValueError, TypeError, OSError) as error:
        raise Blocked(f"{side} inventory failed ({type(error).__name__})") from None
    return state
