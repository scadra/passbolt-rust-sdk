"""Unit tests of the graders of the hard set, on fake server snapshots (no server, no SDK).

    python3 -m unittest discover -s tasks/tests
"""

from __future__ import annotations

import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import check  # noqa: E402
from test_check import ADA, BETTY, ENV, OPS, perm, resource  # noqa: E402

INFRA, MARKETING, NESTED = "f-infra", "f-marketing", "f-nested"
GITHUB, PROD, AWS, TWITTER, UPSERT = "r-github", "r-prod", "r-aws", "r-twitter", "r-upsert"
MISSING = "3f1b2c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"

HARD_ENV = copy.deepcopy(ENV)
HARD_ENV["folders"] = {"Infrastructure": {"id": INFRA}, "Marketing": {"id": MARKETING}}
HARD_ENV["resources"] = {
    "GitHub": {"id": GITHUB},
    "Prod database": {"id": PROD},
    "AWS root": {"id": AWS, "username": "root@passbolt.test", "uri": "https://console.aws.amazon.com",
                 "description": "Root account", "folder": "Infrastructure"},
}


def aws(password: str, perms=None, rid=AWS, **kw) -> dict:
    fields = {"username": "root@passbolt.test", "uri": "https://console.aws.amazon.com",
              "description": "Root account", "folder": INFRA}
    fields.update(kw)
    return resource(rid, "AWS root", password=password,
                    perms=perms if perms is not None else [perm(ADA, 15), perm(OPS, 1, "Group")], **fields)


def ada_snap(*extra, folders=()) -> dict:
    return {"user": "ada", "user_id": ADA, "users": [], "groups": [], "folders": list(folders),
            "resources": [
                resource(GITHUB, "GitHub", password="gh-pass", perms=[perm(ADA, 15), perm(OPS, 7, "Group")]),
                resource(PROD, "Prod database", password="pg-pass", folder=INFRA),
                resource(TWITTER, "Twitter", folder=MARKETING, perms=[perm(ADA, 15), perm(BETTY, 7)]),
                *extra,
            ]}


def betty_snap(*resources) -> dict:
    return {"user": "betty", "user_id": BETTY, "users": [], "groups": [], "folders": [],
            "resources": list(resources)}


def run(task_id, stdout, ada, betty=None, code=0):
    snaps = {"ada": ada, "betty": betty or betty_snap()}
    return check.check(task_id, HARD_ENV, stdout, code, fetch=lambda _p, user: snaps[user])


class RotateShared(unittest.TestCase):
    NEW = check.ROTATED["password"]

    def test_rotated_in_place_and_reencrypted(self):
        verdict = run("rotate_shared", "", ada_snap(aws(self.NEW)), betty_snap(aws(self.NEW)))
        self.assertTrue(verdict["pass"], verdict["reason"])

    def test_betty_still_decrypts_the_old_one(self):
        verdict = run("rotate_shared", "", ada_snap(aws(self.NEW)), betty_snap(aws("old")))
        self.assertIn("not encrypted for her", verdict["reason"])

    def test_recreated_resource_fails(self):
        verdict = run("rotate_shared", "", ada_snap(aws(self.NEW, rid="r-new")), betty_snap(aws(self.NEW)))
        self.assertIn("replaced", verdict["reason"])

    def test_lost_group_permission_fails(self):
        verdict = run("rotate_shared", "", ada_snap(aws(self.NEW, perms=[perm(ADA, 15)])))
        self.assertIn("permissions changed", verdict["reason"])

    def test_changed_description_fails(self):
        verdict = run("rotate_shared", "", ada_snap(aws(self.NEW, description="")))
        self.assertIn("description", verdict["reason"])


class GroupAudit(unittest.TestCase):
    def test_lines_sorted_with_levels(self):
        ada = ada_snap(aws("x"))
        self.assertTrue(run("group_audit", "AWS root\tread\nGitHub\tupdate\n", ada)["pass"])

    def test_numbers_or_spaces_fail(self):
        ada = ada_snap(aws("x"))
        self.assertFalse(run("group_audit", "AWS root\t1\nGitHub\t7\n", ada)["pass"])
        self.assertFalse(run("group_audit", "AWS root read\nGitHub update\n", ada)["pass"])

    def test_empty_output_fails(self):
        self.assertFalse(run("group_audit", "", ada_snap(aws("x")))["pass"])


class MoveAndRevoke(unittest.TestCase):
    def snap(self, folder=None, perms=None):
        ada = ada_snap()
        twitter = ada["resources"][2]
        twitter["folder_parent_id"] = folder
        twitter["permissions"] = perms if perms is not None else [perm(ADA, 15)]
        return ada

    def test_moved_and_revoked(self):
        self.assertTrue(run("move_and_revoke", "", self.snap())["pass"])

    def test_still_in_folder(self):
        self.assertIn("folder", run("move_and_revoke", "", self.snap(folder=MARKETING))["reason"])

    def test_betty_kept_access(self):
        verdict = run("move_and_revoke", "", self.snap(perms=[perm(ADA, 15), perm(BETTY, 1)]))
        self.assertIn("betty still has", verdict["reason"])


class UpsertPassword(unittest.TestCase):
    NEW = check.UPSERT["password"]

    def upsert(self, password, perms=None):
        return resource(UPSERT, "Bench Upsert", password=password, username="svc-upsert",
                        perms=perms if perms is not None else [perm(ADA, 15), perm(BETTY, 1)])

    def test_updated_in_place(self):
        verdict = run("upsert_password", f"{UPSERT}\n", ada_snap(self.upsert(self.NEW)),
                      betty_snap(self.upsert(self.NEW)))
        self.assertTrue(verdict["pass"], verdict["reason"])

    def test_recreated_loses_betty(self):
        verdict = run("upsert_password", f"{UPSERT}\n", ada_snap(self.upsert(self.NEW, [perm(ADA, 15)])))
        self.assertIn("recreated", verdict["reason"])

    def test_duplicate_fails(self):
        ada = ada_snap(self.upsert(self.NEW), resource("r-2", "Bench Upsert", password=self.NEW))
        self.assertIn("2 resources", run("upsert_password", "", ada)["reason"])

    def test_wrong_id_printed(self):
        verdict = run("upsert_password", "r-other\n", ada_snap(self.upsert(self.NEW)),
                      betty_snap(self.upsert(self.NEW)))
        self.assertIn("last line", verdict["reason"])


class ReadMany(unittest.TestCase):
    def test_in_order_with_missing(self):
        out = f"{GITHUB}\tgh-pass\n{MISSING}\tMISSING\n{PROD}\tpg-pass\n"
        self.assertTrue(run("read_many", out, ada_snap())["pass"])

    def test_stopping_at_the_missing_id_fails(self):
        self.assertFalse(run("read_many", f"{GITHUB}\tgh-pass\n{MISSING}\tMISSING\n", ada_snap())["pass"])

    def test_env_resolves_ids_inside_the_value(self):
        ids = check.task_env("read_many", HARD_ENV)["PASSBOLT_RESOURCE_IDS"]
        self.assertEqual(ids, f"{GITHUB},{MISSING},{PROD}")


class NestedFolder(unittest.TestCase):
    def snap(self, parent=INFRA, skip=None):
        items = [resource(f"r-{name}", name, password=password, username=username, folder=NESTED)
                 for name, (username, password) in check.NESTED["items"].items() if name != skip]
        folders = [{"id": NESTED, "name": "Bench Nested", "folder_parent_id": parent, "permissions": []}]
        return ada_snap(*items, folders=folders)

    def test_folder_and_items(self):
        verdict = run("nested_folder", f"{NESTED}\n", self.snap())
        self.assertTrue(verdict["pass"], verdict["reason"])

    def test_folder_at_the_root_fails(self):
        self.assertIn("not inside", run("nested_folder", f"{NESTED}\n", self.snap(parent=None))["reason"])

    def test_missing_item_fails(self):
        self.assertFalse(run("nested_folder", f"{NESTED}\n", self.snap(skip="Bench Nested Kafka"))["pass"])

    def test_items_json_is_given_as_is(self):
        self.assertTrue(check.task_env("nested_folder", HARD_ENV)["PASSBOLT_ITEMS"].startswith('[{"name"'))


if __name__ == "__main__":
    unittest.main()
