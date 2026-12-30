#!/usr/bin/env python3
"""Reconcile managed policy on an isolated SQLite recovery copy."""

import argparse
from hashlib import sha256
import json
import os
import re
import sys
import time

from capture import POSTGRES, Blocked, Broker, decode, digest, encode, private, require, stable, unchanged
from reconcile import check_staged, plan, validate


def save(path, state):
    validate(state)
    doc = {"format": 1, "captured": int(time.time()), "source": state, "inventory": digest(state)}
    data = encode(doc) + b"\n"
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(fd)
    print("PostgreSQL deployment", state["store"]["deployment"], "generation", state["generation"])
    print("SHA256", sha256(data).hexdigest())
    for name in sorted(state["mappings"].keys() | state["external"].keys()):
        print("BLOCKED directory group", name, "requires manual recovery")
    for name in sorted(state["attributes"]):
        print("MANUAL private resource attributes", name)


def load(path, pin):
    data = private(path)
    require(sha256(data).hexdigest() == pin, "snapshot differs from export receipt")
    doc = decode(data)
    require(doc["format"] == 1 and digest(doc["source"]) == doc["inventory"]
            and doc["source"]["store"]["deployment"] and "path" not in doc["source"]["store"],
            "incomplete or unsupported snapshot")
    require(doc["source"]["store"]["schemaChecksum"] == POSTGRES, "unsupported PostgreSQL schema checksum")
    validate(doc["source"])
    return doc


def approval(issued, args, dst, actor, steps):
    return str(issued) + "." + digest([issued, args.sha256, args.offline, args.target_port,
                                      actor, dst, steps])


def report(src, dst, steps, blockers, manual):
    for field in ("contexts", "services", "imports", "attributes", "manual", "mappings",
                  "external", "usernames", "subjects", "principals", "groups", "members", "managers", "limits", "resources",
                  "resourceGroups", "grants", "identity", "previews"):
        for key in sorted(src[field].keys() | dst[field].keys()):
            before, after = dst[field].get(key), src[field].get(key)
            if field == "identity" and before and after:
                # Local counters change even when settings converge.
                before, after = (dict(v, version=None, revision=None) for v in (before, after))
            if before != after:
                print(field, json.dumps(key), json.dumps(before, sort_keys=True), "->",
                      json.dumps(after, sort_keys=True))
    for i, (method, path, body) in enumerate(steps, 1):
        print(i, method, path, json.dumps(body, sort_keys=True) if body else "")
        if path.startswith("rights/"):
            print("  revoke", json.dumps(dst["rights"][path.split("/")[1]], sort_keys=True))
    for field in ("tokens", "credentials", "oauth", "applications"):
        for key, row in sorted(dst[field].items()):
            print("MANUAL", field, json.dumps(key), json.dumps(row, sort_keys=True))
    for note in manual:
        print("MANUAL", note)
    for reason in blockers:
        print("BLOCKED", reason)


def run(args):
    if args.command == "export":
        save(args.file, stable(Broker(args.source_port, args.source_token)))
        return
    doc = load(args.file, args.sha256)
    src = doc["source"]
    age = int(time.time()) - doc["captured"]
    require(age >= 0, "snapshot timestamp is in the future")
    print("Source", src["store"]["deployment"], "generation", src["generation"], "age (seconds)", age)
    if args.offline:
        require(args.source_token is None, "omit source token in offline mode")
        print("OFFLINE. Later revocations are unknown. Reconcile the gap separately.")
    else:
        require(args.source_token and args.source_port != args.target_port, "supply a separate source")
        source = Broker(args.source_port, args.source_token)
        unchanged(src, stable(source), "PostgreSQL changed, export again")
    api = Broker(args.target_port, args.target_token)
    dst = stable(api, args.sqlite_path)
    print("Target", args.sqlite_path, "port", api.port, "generation", dst["generation"], "admin", api.actor)
    print("MANUAL inspect target Broker token rows", dst["store"]["brokerTokens"],
          "and credential rows", dst["store"]["credentials"], "including retained state")
    steps, blockers, manual = plan(src, dst, api)
    report(src, dst, steps, blockers, manual)
    require(not blockers, "resolve blockers and compare again")
    if args.command == "compare":
        if steps:
            print("Approval", approval(int(time.time()), args, dst, api.actor, steps))
        else:
            print("No policy writes needed")
        return
    if args.command == "apply":
        require(re.fullmatch(r"[0-9]{1,12}\.[a-f0-9]{64}", args.approve), "invalid approval")
        issued = int(args.approve.split(".")[0])
        require(0 <= time.time() - issued <= 900
                and args.approve == approval(issued, args, dst, api.actor, steps),
                "expired or mismatched approval, compare again")
        enabling = False
        for i, (method, path, body) in enumerate(steps, 1):
            if not enabling and method == "POST" and path.endswith("/enable"):
                check_staged(src, stable(api, args.sqlite_path), api, steps[i - 1:])
                enabling = True
            print("Applying", i, method, path, flush=True)
            try:
                if body and body.get("expectedRevision") == "on creation":
                    fresh = api(path)
                    require(fresh["revision"] == (2 if fresh["configured"] else 1),
                            "unexpected identity revision on new account")
                    body = {**body, "expectedRevision": fresh["revision"]}
                result = api(path, body, method)
            except Exception as error:
                reason = str(error) if isinstance(error, Blocked) else type(error).__name__
                raise Blocked(f"step {i} {method} {path} failed ({reason})") from None
            if method == "DELETE" and "/members/" in path:
                require(result["removed"] and not result["effectiveMembershipRemains"],
                        "membership removal incomplete")
        dst = stable(api, args.sqlite_path)
        steps, blockers, manual = plan(src, dst, api)
        if steps or blockers:
            report(src, dst, steps, blockers, manual)
        if not args.offline:
            unchanged(src, stable(source), "PostgreSQL changed during apply")
    require(not steps and not blockers, "policy or effective access differs after readback")
    print("Managed policy and active principal previews match the snapshot")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("export", "compare", "apply", "verify"):
        sub = commands.add_parser(command, allow_abbrev=False)
        sub.add_argument("--file", required=True)
        sub.add_argument("--source-token", required=command == "export", metavar="FILE")
        if command == "export":
            sub.add_argument("--source-port", type=int, required=True)
            continue
        source = sub.add_mutually_exclusive_group(required=True)
        source.add_argument("--source-port", type=int)
        source.add_argument("--offline", action="store_true", help="accept unverified freshness")
        sub.add_argument("--sha256", required=True, help="independently retained export receipt")
        sub.add_argument("--target-port", type=int, required=True)
        sub.add_argument("--target-token", required=True, metavar="FILE")
        sub.add_argument("--sqlite-path", required=True, help="absolute copy path reported by Broker")
        if command == "apply":
            sub.add_argument("--approve", required=True, help="exact compare approval, valid for 15 min")
            sub.add_argument("--isolated", action="store_true", required=True,
                             help="confirm fenced ingress, egress and exclusive writes")
    args = parser.parse_args()
    if args.command != "export":
        print("NOT READY TO SERVE. Keep isolated. Review credentials, tokens, sessions, keys, "
              "OAuth, private attributes and external identities per README.", flush=True)
    try:
        run(args)
    except (Exception, KeyboardInterrupt) as error:
        # No upstream response bodies, request headers, token files or parser diagnostics.
        print("STOP", str(error) if isinstance(error, Blocked) else type(error).__name__, file=sys.stderr)
        if args.command == "apply":
            print("If writes started, discard this copy. Restore a clean copy and re-plan.", file=sys.stderr)
        return 1
    if args.command != "export":
        print("NOT READY TO SERVE. Complete mandatory manual recovery before admitting traffic.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
