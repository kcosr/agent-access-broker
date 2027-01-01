import contextlib
import copy
import hashlib
import io
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from capture import POSTGRES, Blocked, decode, import_contract, index, login_contract, preview, private, stable
from reconcile import check_staged, plan
from rollback import approval, load, run, save


def fixture():
    user = dict(kind="user", role="admin", status="active", selfServiceEnabled=True,
                agentTokenIssuance=dict(mode="inherit", allowedExecutionContexts=[]),
                accessKeyTypes=dict(allow=[], deny=[]))
    group = dict(status="active", autoEnrollNewMicrosoftUsers=False, accessKeyTypes=dict(allow=[]),
                 agentTokenIssuance=dict(mode="disabled", allowedExecutionContexts=[]))
    grant = dict(subjects=["group:staff"], service="fake", executionContexts=["internal"],
                 actions=["echo"], resources=dict(resourceIds=[], resourceGroupIds=["projects"]),
                 credentialMode="service", priority=3, status="active")
    return dict(
        store=dict(deployment="fixture", schemaChecksum=POSTGRES, brokerTokens=1, credentials=0), generation=4,
        versions=dict(grants={"read": 2}, resources={"all": 1}, resourceGroups={"projects": 1}),
        tokens={}, credentials={}, oauth={}, applications={}, subjects={}, usernames={},
        contexts={}, services={}, imports={}, attributes={}, mappings={}, external={},
        principals={"admin": user}, groups={"staff": group}, members={"staff": ["admin"]},
        limits={"admin": {}}, managers={}, rights={}, created={"admin": "initial"},
        identity={"admin": dict(paused=False, version=1, configured=True, enabled=True,
                                readOnly=False, revision=2)},
        manual={"admin": dict(blocked=False, mustChangePassword=False, signIn=dict(localPassword="active", microsoft="absent"))},
        previews={"admin": dict(full="full", readOnly="read")},
        grants={"read": grant}, order=["read"],
        resources={"all": dict(resourceType="fake_project", selector=dict(kind="all"),
                               allowedExecutionContexts=["internal"], enabled=True)},
        resourceGroups={"projects": dict(name="Projects", includedResourceIds=["all"],
                                         excludedResourceIds=[])},
    )


class Recovery(unittest.TestCase):
    def setUp(self):
        self.api = Mock(actor="admin", port=1)
        self.src = fixture()
        self.dst = copy.deepcopy(self.src)
        self.dst["store"] = dict(path="/copy", brokerTokens=2, credentials=0)

    def compare(self):
        return plan(self.src, self.dst, self.api)

    def test_no_op_and_incomplete_exports(self):
        self.assertEqual(self.compare(), ([], [], ["admin remove or rotate identity token", "admin reset local password"]))
        self.src["resources"].clear()
        with self.assertRaises(Blocked):
            self.compare()
        with self.assertRaises(Blocked):
            decode(b'{"grants": [], "grants": []}')
        with self.assertRaises(Blocked):
            index([{"id": "x"}, {"id": "x"}], "id")

    def test_protected_receipt(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()):
            path = Path(folder) / "snapshot"
            save(path, self.src)
            pin = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(load(path, pin)["source"], self.src)
            with self.assertRaises(FileExistsError):
                save(path, self.src)
            path.write_bytes(b'{}')
            with self.assertRaises(Blocked):
                load(path, pin)
            path.chmod(0o644)
            with self.assertRaises(Blocked):
                private(path)
            link = Path(folder) / "link"
            link.symlink_to(path)
            with self.assertRaises(OSError):
                private(link)

    def test_double_read_includes_non_policy_changes(self):
        self.dst["members"]["staff"] = []
        with patch("capture.capture", side_effect=[self.src, self.src | {"members": self.dst["members"]}]):
            with self.assertRaises(Blocked):
                stable(self.api)

    def test_unsupported_projection_and_semantic_drift(self):
        self.api.return_value = dict(policyGeneration=4, access=[{"projectionStatus": "too_complex"}])
        with self.assertRaises(Blocked):
            preview(self.api, "principals/admin", ["default"], 4)
        self.dst["previews"]["admin"]["full"] = "different"
        self.assertTrue(self.compare()[1])

    def test_directory_and_private_blockers(self):
        self.dst["mappings"]["staff"] = "stale"
        self.dst["manual"]["admin"]["blocked"] = True
        self.src["attributes"]["all"] = ["private"]
        self.src["manual"]["admin"]["signIn"]["localPassword"] = "disabled"
        errors = " ".join(self.compare()[1])
        for reason in ("directory group", "private", "directory block", "password"):
            self.assertIn(reason, errors)

    def test_local_membership_and_disabled_exclusion(self):
        self.src["members"]["staff"] = []
        self.src["resources"]["secret"] = dict(self.src["resources"]["all"],
                                               selector=dict(kind="exact", value="SECRET"), enabled=False)
        self.src["versions"]["resources"]["secret"] = 1
        self.src["resourceGroups"]["projects"]["excludedResourceIds"] = ["secret"]
        self.src["versions"]["resourceGroups"]["projects"] += 1
        steps, errors, _ = self.compare()
        self.assertFalse(errors)
        self.assertEqual([s[1] for s in steps], [
            "policy/grants/read/disable", "groups/staff/members/admin",
            "policy/resources", "policy/resource-groups/projects", "policy/grants/read/enable"])
        self.assertFalse(steps[2][2]["enabled"])
        self.assertEqual(steps[3][2]["excludedResourceIds"], ["secret"])
        with self.assertRaises(Blocked):
            check_staged(self.src, self.dst, self.api, steps[-1:])

    def test_delete_is_terminal(self):
        self.src["grants"]["read"]["status"] = "deleted"
        self.src["versions"]["grants"]["read"] += 1
        self.assertEqual(self.compare()[0], [("DELETE", "policy/grants/read?expectedVersion=2", None)])
        self.src, self.dst = self.dst, self.src
        self.assertIn("cannot reuse", " ".join(self.compare()[1]))

    def test_append_order_and_priority_clear(self):
        self.src["grants"]["read"]["priority"] = None
        self.src["versions"]["grants"]["read"] += 1
        self.src["grants"]["draft"] = dict(self.src["grants"]["read"], status="disabled", subjects=[])
        self.src["versions"]["grants"]["draft"] = 1
        self.src["order"].append("draft")
        steps, errors, _ = self.compare()
        self.assertFalse(errors)
        self.assertEqual(steps[1][2], {"expectedVersion": 3, "priority": None})
        self.assertEqual(steps[2][2]["subjects"], [])
        self.assertEqual(steps[-1][2], {"expectedVersion": 4})
        self.src["order"].reverse()
        self.assertTrue(self.compare()[1])

    def test_right_expiry_revocation_and_new_id(self):
        row = dict(principalId="admin", service="fake", credentialName="default",
                   right="credentials:self:verify", expiresAt=None, revokedAt=None)
        self.dst["rights"]["old"] = row
        self.src["rights"] = {"new": row, "old": dict(row, revokedAt="2026-01-01T00:00:00Z"),
                              "expired": dict(row, expiresAt="2000-01-01T00:00:00Z")}
        steps = self.compare()[0]
        self.assertIn(("DELETE", "rights/old", None), steps)
        self.assertEqual(sum(s[1] == "rights" for s in steps), 1)
        self.dst["rights"] = {"reissued": row}
        self.assertEqual(self.compare()[0], [])

    def test_import_and_login_contracts_ignore_local_counters(self):
        service = dict(definition={"service": "fake", "adapterKind": "openapi_gateway"}, status="active", credentialInputs={},
                       actions=[dict(definition={"name": "echo"}, version=1, status="active")])
        changed = copy.deepcopy(service)
        changed["actions"][0]["version"] += 1
        changed["slotVersions"] = {"execution": "new"}
        self.assertEqual(import_contract(service), import_contract(changed))
        changed["actions"][0]["status"] = "disabled"
        self.assertNotEqual(import_contract(service), import_contract(changed))
        method = dict(method="oidc", status="active", mustChangePassword=False,
                      oidc=dict(provider="microsoft", tenantId="tenant", userObjectId="test"))
        rotated = copy.deepcopy(method)
        rotated["oidc"]["membershipRenewal"] = {"lastRenewedAt": "later"}
        self.assertEqual(login_contract([method]), login_contract([rotated]))
        rotated["oidc"]["userObjectId"] = "different"
        self.assertNotEqual(login_contract([method]), login_contract([rotated]))

    def test_gateway_guards_need_document_and_manual_review(self):
        row = dict(definition={"service": "inventory", "adapterKind": "openapi_gateway"},
                   status="enabled", credentialInputs={}, actions=[], document={"sha256": "original"})
        self.dst["imports"]["inventory"] = import_contract(row)
        self.src["imports"]["inventory"] = import_contract(row)
        steps, errors, notes = self.compare()
        self.assertFalse(steps or errors)
        self.assertIn("inventory verify retained gateway route guards", notes)
        row["document"]["sha256"] = "new-guard"
        self.src["imports"]["inventory"] = import_contract(row)
        self.assertIn("different configured imports", self.compare()[1])

    def test_missing_microsoft_link_is_manual_but_stale_link_blocks(self):
        self.src["manual"]["admin"]["signIn"]["microsoft"] = "active"
        self.src["manual"]["admin"]["microsoftLink"] = "linked"
        _, errors, notes = self.compare()
        self.assertFalse(errors)
        self.assertIn("admin review microsoftLink", notes)
        self.dst["manual"]["admin"]["signIn"]["microsoft"] = "active"
        self.dst["manual"]["admin"]["microsoftLink"] = "stale"
        self.assertIn("resolve microsoftLink for admin", self.compare()[1])

    def test_forced_password_reset_and_unknown_subject(self):
        self.src["manual"]["admin"]["mustChangePassword"] = True
        self.assertIn("disable stale local password for admin", self.compare()[1])
        self.src["grants"]["read"]["subjects"] = ["user:anonymous"]
        with self.assertRaisesRegex(Blocked, "unknown or anonymous subject in grant read"):
            self.compare()

    def test_unknown_fallback_blocks_override_removal(self):
        self.src["limits"]["admin"] = {"fake": dict(source="default", requests=60, windowSeconds=60)}
        self.dst["limits"]["admin"] = {"fake": dict(source="principal", requests=1, windowSeconds=60)}
        self.assertIn("configured limit", " ".join(self.compare()[1]))

    def test_service_account_name_collision(self):
        self.src["principals"]["robot"] = dict(self.src["principals"]["admin"],
                                                 kind="service_account", role="user")
        self.src["limits"]["robot"] = {}
        self.src["previews"]["robot"] = {}
        self.src["created"]["robot"] = "later"
        from capture import digest
        self.dst["usernames"]["admin"] = {"name": digest("robot"), "state": "usable"}
        self.assertIn("service account ID conflicts", " ".join(self.compare()[1]))

    def test_stale_or_interrupted_apply(self):
        args = SimpleNamespace(command="apply", file="snapshot", sha256="pin", offline=True,
                               source_token=None, target_port=1, target_token="file", sqlite_path="/copy")
        self.src["members"]["staff"] = []
        steps = self.compare()[0]
        args.approve = approval(2000, args, self.dst, "admin", steps)
        with (patch("rollback.load", return_value=dict(source=self.src, captured=1000)),
              patch("rollback.Broker", return_value=self.api), patch("rollback.stable", return_value=self.dst),
              patch("rollback.time.time", return_value=3000) as clock, contextlib.redirect_stdout(io.StringIO())):
            with self.assertRaises(Blocked):
                run(args)
            clock.return_value = 2001
            self.dst["store"]["brokerTokens"] += 1
            with self.assertRaises(Blocked):
                run(args)
            self.api.assert_not_called()
            self.dst["store"]["brokerTokens"] -= 1
            self.api.side_effect = ConnectionResetError
            with self.assertRaisesRegex(Blocked, "step 1 .*ConnectionResetError"):
                run(args)
            self.api.assert_called_once()


if __name__ == "__main__":
    unittest.main()
