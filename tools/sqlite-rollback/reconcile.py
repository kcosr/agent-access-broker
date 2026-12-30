"""Generate a deterministic list of management requests. Never execute a saved plan."""

from datetime import datetime, timezone

from capture import ACCESS, GRANT, GROUP, RESOURCE, RESOURCE_GROUP, RIGHT
from capture import digest, encode, pick, require, segment


def validate(state):
    people = state["principals"]
    teams = state["groups"]
    grants = state["grants"]
    resources = state["resources"]
    groups = state["resourceGroups"]
    require(set(state["order"]) == grants.keys() and len(state["order"]) == len(grants),
            "invalid grant order")
    require(teams.keys() == state["members"].keys()
            and people.keys() == state["limits"].keys() == state["created"].keys()
            and state["identity"].keys() == state["manual"].keys()
            == {k for k, row in people.items() if row["kind"] == "user"}
            and state["previews"].keys() == {k for k, row in people.items() if row["status"] == "active"},
            "incomplete identity inventory")
    for key, fields in (("principals", "kind status " + ACCESS), ("groups", GROUP),
                        ("resources", RESOURCE), ("resourceGroups", RESOURCE_GROUP),
                        ("grants", GRANT), ("rights", RIGHT + " revokedAt")):
        for name, row in state[key].items():
            segment(name)
            require(set(row) == set(fields.split()), "unsupported fields in " + key)
    for key in ("grants", "resources", "resourceGroups"):
        require(state[key].keys() == state["versions"][key].keys(), "incomplete versions")
    for row in resources.values():
        selector = row["selector"]
        require(selector == {"kind": "all"} or
                (set(selector) == {"kind", "value"} and selector["kind"] in ("exact", "namespace", "subtree")
                 and isinstance(selector["value"], str)), "invalid resource selector")
    for row in [*people.values(), *teams.values()]:
        require(row["status"] in ("active", "disabled"), "invalid identity status")
        require(set(row["agentTokenIssuance"]) == {"mode", "allowedExecutionContexts"}
                and set(row["accessKeyTypes"]) == ({"allow", "deny"} if "kind" in row else {"allow"}),
                "incomplete access settings")
    for members in state["members"].values():
        require(set(members) <= people.keys(), "unknown member")
    for row in state["rights"].values():
        require(row["principalId"] in people, "unknown right owner")
    require(state["managers"].keys() <= people.keys(), "unknown service manager")
    for row in groups.values():
        require(set(row["includedResourceIds"] + row["excludedResourceIds"]) <= resources.keys(),
                "missing resource group dependency")
    for name, grant in grants.items():
        if grant["status"] == "deleted":
            continue
        require(grant["status"] in ("active", "disabled"), "invalid grant status")
        refs = grant["resources"]
        require(set(refs) == {"resourceIds", "resourceGroupIds"}
                and set(refs["resourceIds"]) <= resources.keys()
                and set(refs["resourceGroupIds"]) <= groups.keys(), "missing grant dependency")
        for subject in grant["subjects"]:
            kind, _, target = subject.partition(":")
            require((kind == "user" and target in people) or (kind == "group" and target in teams),
                    f"unknown or anonymous subject in grant {name}")


def edges(state, key):
    return {(k, v) for k, values in state[key].items() for v in values}


def live_rights(state, now):
    result = {}
    for key, row in sorted(state["rights"].items()):
        if row["revokedAt"] is not None:
            continue
        expiry = row["expiresAt"]
        if expiry and datetime.fromisoformat(expiry) <= now:
            continue
        result.setdefault(encode(pick(row, RIGHT)), []).append(key)
    return result


def differences(want, have):
    return {k: v for k, v in want.items() if have.get(k) != v}


def restrict_identity(name, path, src, dst, phase, blockers, manual):
    before = dst["manual"].get(name, {
        "signIn": {"localPassword": "absent", "microsoft": "absent"},
        "blocked": False, "liftsDisable": False,
    })
    after = src["manual"][name]
    if before["blocked"] or after["blocked"]:
        manual.append(f"{name} review Microsoft disable and automatic reactivation")
        if src["principals"][name]["status"] != "disabled":
            blockers.append(f"resolve directory block for {name}")
    for key in ("applications", "bindings", "microsoftLink", "enrollment", "signIn"):
        if before.get(key) == after.get(key):
            continue
        manual.append(f"{name} review {key}")
        # Never require an operator to restore an absent sign-in path on the copy.
        if key != "signIn" and key in before:
            blockers.append(f"resolve {key} for {name}")
    if before["signIn"]["localPassword"] == "active":
        manual.append(f"{name} reset local password")
        if (after["signIn"]["localPassword"] != "active" or
                (after["mustChangePassword"] and not before["mustChangePassword"])):
            blockers.append(f"disable stale local password for {name}")
    microsoft = before["signIn"]["microsoft"]
    if microsoft != "absent" and microsoft != after["signIn"]["microsoft"]:
        blockers.append(f"Microsoft login link for {name}")
    desired = src["identity"][name]
    gate = dst["identity"].get(name)
    if not gate or gate["configured"]:
        manual.append(f"{name} remove or rotate identity token")
    if desired["paused"] and (not gate or not gate["paused"]):
        phase.append(("PATCH", path + "/identity-access",
                      {"paused": True, "expectedVersion": gate["version"] if gate else 1}))
    settings = {}
    if not desired["enabled"] and (not gate or gate["enabled"]):
        settings["enabled"] = False
    if desired["readOnly"] and (not gate or not gate["readOnly"]):
        settings["readOnly"] = True
    if settings:
        # For a new user the revision depends on whether creation generated inventory.
        phase.append(("PATCH", path + "/identity-token",
                      {**settings, "expectedRevision": gate["revision"] if gate else "on creation"}))
    if not desired["configured"] and (not gate or gate["configured"]):
        phase.append(("DELETE", path + "/identity-token", None))
    if gate and ((gate["paused"] and not desired["paused"]) or
                 (not gate["enabled"] and desired["enabled"]) or
                 (gate["readOnly"] and not desired["readOnly"]) or
                 (not gate["configured"] and desired["configured"])):
        manual.append(f"{name} retain stricter identity controls")


def check_limits(src, dst, blockers):
    # Removing an override exposes the configured fallback. Require an independent
    # observation of that fallback on the copy, even for a newly created principal.
    defaults = {service: limit for limits in dst["limits"].values()
                for service, limit in limits.items() if limit["source"] != "principal"}
    for person, limits in src["limits"].items():
        for service, limit in limits.items():
            if limit["source"] != "principal" and defaults.get(service) != limit:
                blockers.append(f"unknown or different configured limit for {person} {service}")


def plan(src, dst, api, *, staged=False):
    validate(src)
    validate(dst)
    remove, change, add, enable = [], [], [], []
    blockers, manual = [], []
    for field in ("contexts", "services", "imports"):
        if src[field] != dst[field]:
            blockers.append("different configured " + field)
    for service, contract in sorted((dst["imports"] | src["imports"]).items()):
        if contract["adapter"] == "openapi_gateway":
            manual.append(f"{service} verify retained gateway route guards")
    for field in ("mappings", "external"):
        for key in sorted(src[field].keys() | dst[field].keys()):
            blockers.append(f"directory group {key} requires manual reconciliation ({field})")
    for key in sorted(src["attributes"].keys() | dst["attributes"].keys()):
        manual.append(f"re-enter and confirm private attributes on {key}")
        if src["attributes"].get(key) != dst["attributes"].get(key):
            blockers.append(f"private attributes differ on {key}")
    people = src["principals"]
    for side in (src, dst):
        actor = side["principals"].get(api.actor, {})
        require(actor.get("role") == "admin" and actor["status"] == "active",
                "target bearer must belong to an active admin common to both stores")
    for field in ("principals", "groups", "grants"):
        for key in sorted(dst[field].keys() - src[field].keys()):
            blockers.append(f"{field}/{key} missing from authoritative history, check lineage")
    check_limits(src, dst, blockers)
    for name in sorted(people):
        want = people[name]
        old = dst["principals"].get(name)
        path = "principals/" + segment(name)
        if old and old["kind"] != want["kind"]:
            blockers.append(f"principal kind changed for {name}")
        if src["subjects"].get(name) != dst["subjects"].get(name):
            blockers.append(f"external subject mismatch for {name}")
        if dst["usernames"].get(name) != src["usernames"].get(name):
            if name in dst["usernames"]:
                blockers.append(f"resolve account username for {name}")
            elif want["kind"] == "user":
                manual.append(f"{name} set and confirm username")
        if not old:
            if want["kind"] == "service_account" and any(
                    r["name"] == digest(name) for r in dst["usernames"].values()):
                blockers.append(f"service account ID conflicts with held username {name}")
            change.append(("POST", "principals", {"principalId": name, "kind": want["kind"]}))
        if want["kind"] == "user":
            restrict_identity(name, path, src, dst, remove if old else change, blockers, manual)
        lifts = dst["manual"].get(name, {}).get("liftsDisable")
        if want["status"] != (old or {"status": "active"})["status"] or lifts:
            phase = remove if old and want["status"] == "disabled" else change
            phase.append(("PATCH", path, {"status": want["status"]}))
        patch = differences(pick(want, ACCESS), old or {})
        if patch:
            phase = remove if old and (want["role"] == "user" or old["role"] == "admin"
                                       or patch.get("selfServiceEnabled") is False) else change
            phase.append(("PATCH", path + "/access", patch))
        limits = dst["limits"].get(name, {})
        for service, limit in sorted(src["limits"][name].items()):
            previous = limits.get(service)
            if limit == previous:
                continue
            endpoint = path + "/service-limits/" + segment(service)
            if limit["source"] == "principal":
                change.append(("PUT", endpoint, pick(limit, "requests windowSeconds")))
            elif previous and previous["source"] == "principal":
                change.append(("DELETE", endpoint, None))
            elif previous:
                blockers.append(f"configured limit differs for {name} {service}")

    for group, want in sorted(src["groups"].items()):
        old = dst["groups"].get(group)
        if not old:
            change.append(("POST", "groups", {"groupId": group}))
        patch = differences(want, old or {"status": "active"})
        if patch:
            phase = remove if old and want["status"] == "disabled" else change
            phase.append(("PATCH", "groups/" + segment(group), patch))

    for field in ("members", "managers"):
        wanted, current = edges(src, field), edges(dst, field)
        for first, second in sorted(wanted ^ current):
            if field == "members":
                path = f"groups/{segment(first)}/members/{segment(second)}"
            else:
                path = f"policy/services/{segment(second)}/managers/{segment(first)}"
            if (first, second) in current:
                remove.insert(0, ("DELETE", path, None))
            elif field == "managers" and people[first]["status"] == "disabled":
                manual.append(f"exclude dormant manager {first} {second}")
            else:
                add.append(("PUT", path, None))

    now = datetime.now(timezone.utc)
    wanted, current = live_rights(src, now), live_rights(dst, now)
    for key in sorted(current.keys() | wanted.keys()):
        old, new = current.get(key, []), wanted.get(key, [])
        # Honor explicit revocations even if another right with the same scope was issued.
        revoked = [k for k in old if k in src["rights"] and src["rights"][k]["revokedAt"]]
        keep = sorted(set(old) - set(revoked), key=lambda k: (k not in new, k))
        for right in revoked + keep[len(new):]:
            remove.insert(0, ("DELETE", "rights/" + segment(right), None))
        for right in new[len(keep):]:
            body = pick(src["rights"][right], RIGHT)
            if people[body["principalId"]]["status"] == "disabled":
                manual.append(f"exclude dormant right {right} for {body['principalId']}")
            else:
                add.append(("POST", "rights", body))

    catalog, obsolete = [], []
    for field, path in (("resources", "policy/resources"), ("resourceGroups", "policy/resource-groups")):
        for name, row in sorted(src[field].items()):
            old = dst[field].get(name)
            if old == row:
                continue
            if field == "resources":
                for other, prior in dst[field].items():
                    if other != name and pick(prior, "resourceType selector") == pick(row, "resourceType selector"):
                        blockers.append(f"selector collision {name} with {other}")
            if not old:
                catalog.append(("POST", path, {"id": name, **row}))
            else:
                patch = differences(row, old)
                if "selector" in patch or "resourceType" in patch:
                    patch["browserUrl"] = None
                patch["expectedVersion"] = dst["versions"][field][name]
                catalog.append(("PATCH", path + "/" + segment(name), patch))
        for name in sorted(dst[field].keys() - src[field].keys()):
            endpoint = path + "/" + segment(name)
            for ref in api(endpoint + "/used-by"):
                if ref["kind"] == "token":
                    blockers.append(f"revoke token {ref['id']} for {ref['principalId']} using {name}"
                                    " (check application access separately)")
            version = dst["versions"][field][name]
            obsolete.insert(0, ("DELETE", endpoint + f"?expectedVersion={version}", None))

    def retained(state):
        return [k for k in state["order"] if state["grants"][k]["status"] != "deleted"]

    order = retained(src)
    if ([k for k in retained(dst) if k in order] + [k for k in order if k not in dst["grants"]]) != order:
        blockers.append("cannot reproduce retained grant order")
    revoke, stage = [], []
    for name in src["order"]:
        want = src["grants"][name]
        old = dst["grants"].get(name)
        path = "policy/grants/" + segment(name)
        version = dst["versions"]["grants"].get(name)
        if want["status"] == "deleted":
            if old and old["status"] != "deleted":
                revoke.append(("DELETE", path + f"?expectedVersion={version}", None))
            elif not old:
                manual.append(f"exclude historical tombstone {name}, absent in backup")
            continue
        if old and old["status"] == "deleted":
            blockers.append(f"cannot reuse deleted grant {name}")
            continue
        if old == want and not (catalog or obsolete or remove or change or add):
            continue
        if old and old["status"] == "active":
            revoke.append(("POST", path + "/disable", {"expectedVersion": version}))
            version += 1
        if old:
            patch = differences(want, old)
            patch.pop("status", None)
            if patch:
                stage.append(("PATCH", path, {**patch, "expectedVersion": version}))
                version += 1
        else:
            stage.append(("POST", "policy/grants", {**want, "grantId": name, "status": "disabled"}))
            version = 1
        if want["status"] == "active":
            enable.append(("POST", path + "/enable", {"expectedVersion": version}))

    steps = revoke + remove + change + catalog + stage + obsolete + add + enable
    if steps:
        if dst["generation"] > src["generation"]:
            blockers.append("target generation ahead of source, use pristine backup")
        for name in dst["created"].keys() & src["created"].keys():
            if dst["created"][name] != src["created"][name]:
                blockers.append(f"principal creation mismatch {name}")
        for field, versions in dst["versions"].items():
            for name, version in versions.items():
                desired = src["versions"][field].get(name)
                if desired is not None and (version > desired or
                        (version == desired and dst[field][name] != src[field][name])):
                    blockers.append(f"conflicting version {field}/{name}")
    elif (not staged and src["previews"] != dst["previews"]) or src["limits"] != dst["limits"]:
        blockers.append("effective access or limits differ")
    return steps, sorted(blockers), sorted(manual)


def check_staged(src, current, api, remaining):
    """Verify the disabled candidates and their dependencies before opening grants."""
    grants = dict(src["grants"])
    for method, path, body in remaining:
        require(method == "POST" and path.endswith("/enable"), "unexpected enable phase")
        name = path.split("/")[2]
        require(current["versions"]["grants"][name] == body["expectedVersion"],
                "staged grant version mismatch")
        grants[name] = {**grants[name], "status": "disabled"}
    pending, blockers, _ = plan({**src, "grants": grants}, current, api, staged=True)
    require(not pending and not blockers, "staging readback failed before enable")
