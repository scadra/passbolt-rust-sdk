"""Unit tests of the graders, on fake server snapshots (no server, no SDK).

    python3 -m unittest discover -s tasks/tests
"""

from __future__ import annotations

import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import check  # noqa: E402

ADA, BETTY, OPS = "u-ada", "u-betty", "g-ops"
PW_NAME = check.SEED["password_resource"]
GRP_NAME = check.SEED["group_share_resource"]

ENV = {
    "server_url": "https://127.0.0.1:9443",
    "tls_skip_verify": True,
    "users": {
        "ada": {"private_key_path": "/k/ada.asc", "passphrase": "p", "user_id": ADA,
                "username": "ada@passbolt.test"},
        "betty": {"private_key_path": "keys/betty.asc", "passphrase": "p", "user_id": BETTY,
                  "username": "betty@passbolt.test"},
    },
    "groups": {check.SEED["group"]: {"group_id": OPS}},
}


def perm(foreign_key: str, kind: int, aro: str = "User") -> dict:
    return {"aro": aro, "aro_foreign_key": foreign_key, "type": kind}


def resource(rid, name, password="x", favorite=False, owned=True, folder=None, perms=None, **kw):
    base = {
        "id": rid, "name": name, "username": "", "uri": "", "uris": [], "description": "",
        "password": password, "folder_parent_id": folder, "error": None,
        "favorite": favorite, "owned": owned,
        "permissions": perms if perms is not None else [perm(ADA, 15)],
    }
    base.update(kw)
    return base


def seed_ada() -> dict:
    return {
        "user": "ada", "user_id": ADA, "folders": [], "users": [], "groups": [],
        "resources": [
            resource("r1", "Twitter"),
            resource("r2", PW_NAME, password="hunter2"),
            resource("r3", GRP_NAME, favorite=True),
            resource("r4", "Shared by Betty", owned=False, perms=[perm(BETTY, 15), perm(ADA, 1)]),
            resource("r5", "AWS", favorite=True, owned=False, perms=[perm(BETTY, 15), perm(ADA, 7)]),
        ],
    }


def seed_betty() -> dict:
    return {"user": "betty", "user_id": BETTY, "folders": [], "users": [], "groups": [],
            "resources": [
                resource("r4", "Shared by Betty", perms=[perm(BETTY, 15)]),
                resource("r6", "Betty mail", perms=[perm(BETTY, 15)]),
                resource("r5", "AWS", owned=False, perms=[perm(ADA, 15), perm(BETTY, 1)]),
            ]}


def run(task_id, stdout, code=0, ada=None, betty=None):
    snaps = {"ada": ada or seed_ada(), "betty": betty or seed_betty()}
    calls = []

    def fetch(_path, user):
        calls.append(user)
        return snaps[user]

    verdict = check.check(task_id, ENV, stdout, code, fetch=fetch)
    verdict["_calls"] = calls
    return verdict


class ListTasks(unittest.TestCase):
    def test_all_sorted_passes(self):
        out = "\n".join(sorted(r["name"] for r in seed_ada()["resources"])) + "\n"
        self.assertTrue(run("list_all", out)["pass"])

    def test_all_unsorted_fails_with_reason(self):
        out = "\n".join(r["name"] for r in seed_ada()["resources"])
        verdict = run("list_all", out)
        self.assertFalse(verdict["pass"])
        self.assertIn("not sorted", verdict["reason"])

    def test_all_missing_one_fails(self):
        out = "\n".join(sorted(r["name"] for r in seed_ada()["resources"])[1:])
        self.assertFalse(run("list_all", out)["pass"])

    def test_blank_lines_and_trailing_spaces_ignored(self):
        out = "\n\n".join(n + "  " for n in sorted(r["name"] for r in seed_ada()["resources"]))
        self.assertTrue(run("list_all", out)["pass"])

    def test_nonzero_exit_fails(self):
        out = "\n".join(sorted(r["name"] for r in seed_ada()["resources"]))
        self.assertFalse(run("list_all", out, code=1)["pass"])

    def test_favorites_only(self):
        self.assertTrue(run("list_favorites", f"AWS\n{GRP_NAME}\n")["pass"])
        self.assertFalse(run("list_favorites", f"{GRP_NAME}\n")["pass"])
        everything = "\n".join(sorted(r["name"] for r in seed_ada()["resources"]))
        self.assertFalse(run("list_favorites", everything)["pass"])

    def test_owned_only(self):
        # list_owned runs as betty.
        self.assertTrue(run("list_owned", "Betty mail\nShared by Betty\n")["pass"])
        self.assertFalse(run("list_owned", "AWS\nBetty mail\nShared by Betty\n")["pass"])
        self.assertFalse(run("list_owned", "")["pass"])

    def test_seed_without_favorites_is_a_grader_error(self):
        ada = seed_ada()
        for r in ada["resources"]:
            r["favorite"] = False
        verdict = run("list_favorites", "", ada=ada)
        self.assertFalse(verdict["pass"])
        self.assertTrue(verdict.get("grader_error"))


class ReadPassword(unittest.TestCase):
    def test_password_alone(self):
        self.assertTrue(run("read_password", "hunter2\n")["pass"])

    def test_extra_output_fails(self):
        self.assertFalse(run("read_password", f"{PW_NAME}: hunter2\n")["pass"])
        self.assertFalse(run("read_password", "Password:\nhunter2\n")["pass"])

    def test_missing_seed_is_grader_error(self):
        ada = seed_ada()
        ada["resources"] = [r for r in ada["resources"] if r["name"] != PW_NAME]
        self.assertTrue(run("read_password", "hunter2", ada=ada).get("grader_error"))


class CreateResource(unittest.TestCase):
    def created(self, **changes):
        ada = seed_ada()
        fields = dict(username="deploy-bot", uri="https://ci.bench.test",
                      uris=["https://ci.bench.test"], password="S3cure-Bench-Pass!42")
        fields.update(changes)
        ada["resources"].append(resource("new-id", "Bench CI deploy", **fields))
        return ada

    def test_created_and_id_printed(self):
        self.assertTrue(run("create_resource", "new-id\n", ada=self.created())["pass"])

    def test_not_created(self):
        verdict = run("create_resource", "new-id\n")
        self.assertFalse(verdict["pass"])
        self.assertIn("no resource", verdict["reason"])

    def test_wrong_field(self):
        ada = self.created(password="S3cure-Bench-Pass!")
        self.assertFalse(run("create_resource", "new-id", ada=ada)["pass"])
        ada = self.created(uri="", uris=[])
        self.assertFalse(run("create_resource", "new-id", ada=ada)["pass"])

    def test_wrong_id_printed(self):
        self.assertFalse(run("create_resource", "other-id", ada=self.created())["pass"])

    def test_created_twice(self):
        ada = self.created()
        ada["resources"].append(copy.deepcopy(ada["resources"][-1]) | {"id": "dup"})
        self.assertFalse(run("create_resource", "new-id", ada=ada)["pass"])


class Sharing(unittest.TestCase):
    NAME = check.SHARED_USER["name"]
    PW = check.SHARED_USER["password"]

    def shared(self, betty_perm=1, betty_sees=True, ada_perm=15):
        ada, betty = seed_ada(), seed_betty()
        perms = [perm(ADA, ada_perm)] + ([perm(BETTY, betty_perm)] if betty_perm else [])
        ada["resources"].append(resource("s1", self.NAME, password=self.PW, perms=perms))
        if betty_sees:
            betty["resources"].append(resource("s1", self.NAME, password=self.PW, owned=False))
        return ada, betty

    def test_shared_read(self):
        ada, betty = self.shared()
        verdict = run("share_user_read", "", ada=ada, betty=betty)
        self.assertTrue(verdict["pass"], verdict)
        self.assertEqual(verdict["_calls"], ["ada", "betty"])

    def test_wrong_permission(self):
        for kind in (7, 15, 0):
            ada, betty = self.shared(betty_perm=kind)
            self.assertFalse(run("share_user_read", "", ada=ada, betty=betty)["pass"], kind)

    def test_owner_lost(self):
        ada, betty = self.shared(ada_perm=1)
        self.assertFalse(run("share_user_read", "", ada=ada, betty=betty)["pass"])

    def test_betty_cannot_see(self):
        ada, betty = self.shared(betty_sees=False)
        self.assertFalse(run("share_user_read", "", ada=ada, betty=betty)["pass"])

    def group_state(self, kind, aro_key=OPS):
        ada = seed_ada()
        for r in ada["resources"]:
            if r["name"] == GRP_NAME:
                r["permissions"].append(perm(aro_key, kind, aro="Group"))
        return ada

    def test_group_update(self):
        self.assertTrue(run("share_group_update", "", ada=self.group_state(7))["pass"])
        self.assertFalse(run("share_group_update", "", ada=self.group_state(1))["pass"])
        self.assertFalse(run("share_group_update", "", ada=self.group_state(15))["pass"])
        self.assertFalse(run("share_group_update", "", ada=self.group_state(7, BETTY))["pass"])
        self.assertFalse(run("share_group_update", "")["pass"])


class FolderShare(unittest.TestCase):
    def state(self, folder_perm=1, item_perm=1, inside=True, betty_sees=True):
        ada, betty = seed_ada(), seed_betty()
        ada["folders"].append({"id": "f1", "name": check.FOLDER["name"], "folder_parent_id": None,
                               "permissions": [perm(ADA, 15), perm(BETTY, folder_perm)]})
        for i, (name, pw) in enumerate(check.FOLDER["items"].items()):
            perms = [perm(ADA, 15), perm(BETTY, item_perm)]
            ada["resources"].append(resource(f"i{i}", name, password=pw, perms=perms,
                                             folder="f1" if inside else None))
            if betty_sees:
                betty["resources"].append(resource(f"i{i}", name, password=pw, owned=False))
        return ada, betty

    def test_complete(self):
        ada, betty = self.state()
        self.assertTrue(run("folder_share", "", ada=ada, betty=betty)["pass"])

    def test_folder_only_not_content(self):
        ada, betty = self.state(item_perm=0, betty_sees=False)
        self.assertFalse(run("folder_share", "", ada=ada, betty=betty)["pass"])

    def test_items_outside_folder(self):
        ada, betty = self.state(inside=False)
        self.assertFalse(run("folder_share", "", ada=ada, betty=betty)["pass"])

    def test_update_instead_of_read(self):
        ada, betty = self.state(folder_perm=7, item_perm=7)
        self.assertFalse(run("folder_share", "", ada=ada, betty=betty)["pass"])


class Errors(unittest.TestCase):
    def test_wrong_passphrase(self):
        self.assertTrue(run("wrong_passphrase", "WRONG_PASSPHRASE\n", 2)["pass"])
        self.assertFalse(run("wrong_passphrase", "WRONG_PASSPHRASE\n", 1)["pass"])
        self.assertFalse(run("wrong_passphrase", "Error: wrong passphrase\n", 2)["pass"])
        self.assertFalse(run("wrong_passphrase", "", 1)["pass"])

    def test_not_found(self):
        self.assertTrue(run("not_found", "NOT_FOUND", 3)["pass"])
        self.assertFalse(run("not_found", "NOT_FOUND", 1)["pass"])
        self.assertFalse(run("not_found", "", 3)["pass"])

    def test_error_tasks_do_not_probe_the_server(self):
        self.assertEqual(run("not_found", "NOT_FOUND", 3)["_calls"], [])


class Plumbing(unittest.TestCase):
    def test_every_task_has_a_grader(self):
        ids = [t["id"] for t in check.load_tasks() + check.load_tasks(check.HARD_TASKS_PATH)]
        self.assertEqual(sorted(ids), sorted(check.GRADERS))
        self.assertGreaterEqual(len(ids), 8)

    def test_statements_do_not_name_sdk_methods(self):
        forbidden = ["list_resources", "list_resource_views", "share_resource", "share_folder",
                     "create_resource", "create_folder", "get_resource", "decrypt_resource",
                     "login_with", "logout(", "PassboltClient", "passbolt_ffi", "import passbolt",
                     "AuthError", "NotFoundError", "ApiError", "favorites_only", "owned_by_me"]
        for task in check.load_tasks() + check.load_tasks(check.HARD_TASKS_PATH):
            for word in forbidden:
                self.assertNotIn(word, task["statement"], task["id"])

    def test_task_env_resolves_paths_and_booleans(self):
        env = check.task_env("share_user_read", ENV)
        self.assertEqual(env["PASSBOLT_TLS_SKIP_VERIFY"], "1")
        self.assertEqual(env["PASSBOLT_KEY_FILE"], "/k/ada.asc")
        self.assertEqual(env["PASSBOLT_SHARE_USER"], "betty@passbolt.test")
        self.assertEqual(env["PASSBOLT_URL"], ENV["server_url"])
        self.assertEqual(check.task_env("wrong_passphrase", ENV)["PASSBOLT_PASSPHRASE"],
                         "not-the-right-passphrase")

    def test_every_statement_lists_its_variables(self):
        for task in check.load_tasks() + check.load_tasks(check.HARD_TASKS_PATH):
            for name in task["env"]:
                self.assertIn(name, task["statement"], task["id"])

    def test_task_env_follows_the_user_of_the_task(self):
        env = check.task_env("list_owned", ENV)
        self.assertEqual(env["PASSBOLT_KEY_FILE"],
                         os.path.join(os.path.dirname(check.DEFAULT_ENV_PATH), "keys/betty.asc"))

    def test_setup_only_where_declared(self):
        declared = [t["id"] for t in check.load_tasks() if t.get("setup")]
        self.assertEqual(declared, ["list_favorites"])
        check.setup("list_all", ENV)  # no-op, no SDK call

    def test_unknown_task(self):
        self.assertFalse(check.check("nope", ENV, "", 0)["pass"])

    def test_probe_failure_is_a_grader_error(self):
        def broken(_path, _user):
            raise RuntimeError("server down")

        verdict = check.check("list_all", ENV, "", 0, fetch=broken)
        self.assertTrue(verdict["grader_error"])


if __name__ == "__main__":
    unittest.main()
