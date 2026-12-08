import yaml, sys
SEED_PASSWORD = sys.argv[1]; SEED_GROUP_RES = sys.argv[2]; GROUP = sys.argv[3]
COMMON = {
    "PASSBOLT_URL": "{server_url}",
    "PASSBOLT_KEY_FILE": "{users.ada.private_key_path}",
    "PASSBOLT_PASSPHRASE": "{users.ada.passphrase}",
    "PASSBOLT_TLS_SKIP_VERIFY": "{tls_skip_verify}",
}
PRE = (
    "Write a complete Python 3 script that uses the Passbolt Python SDK described in the "
    "documentation above. The script reads its configuration from these environment variables:\n"
    "- PASSBOLT_URL: the base URL of the Passbolt server\n"
    "- PASSBOLT_KEY_FILE: the path of a file holding the user's ASCII-armored OpenPGP private key\n"
    "- PASSBOLT_PASSPHRASE: the passphrase of that private key\n"
    "- PASSBOLT_TLS_SKIP_VERIFY: \"1\" when the server uses a self-signed certificate, in which "
    "case TLS certificate verification must be disabled; \"0\" otherwise\n"
    "{extra}"
    "The script logs in as that user, does the work below, and logs out before it ends. "
    "Print nothing on stdout but what is asked (use stderr for anything else).\n\n"
    "Task: "
)
def t(id, apis, text, extra_env=None, extra_doc="", user="ada", setup=None):
    env = {k: v.replace("users.ada.", f"users.{user}.") for k, v in COMMON.items()}
    env.update(extra_env or {})
    task = {"id": id, "user": user, "api": apis,
            "statement": PRE.replace("{extra}", extra_doc) + text, "env": env}
    if setup:
        task["setup"] = setup
    return task
tasks = [
    t("list_all", ["login", "tls", "list_resources", "decrypted_metadata", "logout"],
      "Print the name of every resource the user can access, one name per line, sorted "
      "alphabetically (Python's default string order)."),
    t("list_favorites", ["login", "tls", "list_resources:favorites_only", "decrypted_metadata", "logout"],
      "Print the name of every resource the user has marked as a favorite, and only those, one "
      "name per line, sorted alphabetically (Python's default string order).",
      setup="after reset, ada marks GitHub and Prod database as favorites (check.setup)"),
    t("list_owned", ["login", "tls", "list_resources:owned_by_me", "decrypted_metadata", "logout"],
      "Print the name of every resource the user owns (has the owner permission on), and only "
      "those: leave out the resources other users shared with lower permissions. One name per "
      "line, sorted alphabetically (Python's default string order).", user="betty"),
    t("read_password", ["login", "tls", "search", "decrypt_secret", "logout"],
      f"Find the resource whose name is exactly \"{SEED_PASSWORD}\" and print its decrypted "
      "password, alone on one line."),
    t("create_resource", ["login", "tls", "create_resource", "logout"],
      "Create a new password resource with name \"Bench CI deploy\", username \"deploy-bot\", "
      "URI \"https://ci.bench.test\" and password \"S3cure-Bench-Pass!42\". Then print the ID "
      "of the created resource, alone on one line."),
    t("share_user_read", ["login", "tls", "create_resource", "find_user", "share_resource:user", "permission_type", "logout"],
      "Create a new password resource named \"Bench shared with Betty\" with password "
      "\"betty-read-only-7\", then share it with the user whose username (email) is in "
      "PASSBOLT_SHARE_USER, with read-only access. The user running the script must stay owner.",
      {"PASSBOLT_SHARE_USER": "{users.betty.username}"},
      "- PASSBOLT_SHARE_USER: the username (email address) of another Passbolt user\n"),
    t("share_group_update", ["login", "tls", "search", "find_group", "share_resource:group", "permission_type", "logout"],
      f"Find the existing resource named exactly \"{SEED_GROUP_RES}\" and share it with the group "
      "whose name is in PASSBOLT_GROUP, with the permission to update it (not owner, not "
      "read-only). The user running the script must stay owner.",
      {"PASSBOLT_GROUP": GROUP},
      "- PASSBOLT_GROUP: the name of a Passbolt group\n"),
    t("folder_share", ["login", "tls", "create_folder", "create_resource:folder", "find_user", "share_folder:with_content", "permission_type", "logout"],
      "Create a folder named \"Bench Ops Folder\". In that folder, create two password "
      "resources: \"Bench Folder Item A\" with password \"item-a-pass-1\" and \"Bench Folder "
      "Item B\" with password \"item-b-pass-2\". Then share the folder and everything in it "
      "with the user whose username (email) is in PASSBOLT_SHARE_USER, with read-only access.",
      {"PASSBOLT_SHARE_USER": "{users.betty.username}"},
      "- PASSBOLT_SHARE_USER: the username (email address) of another Passbolt user\n"),
    t("wrong_passphrase", ["login", "tls", "errors:auth"],
      "Log in and print the number of resources the user can access. If the login fails "
      "because the passphrase is wrong, print exactly WRONG_PASSPHRASE on stdout and exit with "
      "status 2. If anything else fails, exit with status 1.",
      {"PASSBOLT_PASSPHRASE": "not-the-right-passphrase"}),
    t("not_found", ["login", "tls", "get_resource", "decrypt_secret", "errors:not_found"],
      "Print the decrypted password of the resource whose ID is in PASSBOLT_RESOURCE_ID. If "
      "no resource has that ID, print exactly NOT_FOUND on stdout and exit with status 3. If "
      "anything else fails, exit with status 1.",
      {"PASSBOLT_RESOURCE_ID": "3f1b2c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"},
      "- PASSBOLT_RESOURCE_ID: the ID (UUID) of a resource\n"),
]
# The hard set (`gen_tasks.py ... hard > hard.yaml`): several steps each, and the traps the core
# set leaves out: re-encryption on update, permissions missing from lists, a revoke, an error in
# the middle of a loop. Kept apart so the core results stay comparable.
hard = [
    t("rotate_shared", ["login", "tls", "search", "update_resource:secret", "reencrypt_shared", "logout"],
      "The resource named exactly \"AWS root\" is shared with other users. Replace its password "
      "with the value of PASSBOLT_NEW_PASSWORD, and keep everything else as it is: name, "
      "username, URI, description, folder and permissions. Every user who could decrypt the old "
      "password must be able to decrypt the new one.",
      {"PASSBOLT_NEW_PASSWORD": "aws-Rotated-Babbage-2026"},
      "- PASSBOLT_NEW_PASSWORD: the new password\n"),
    t("group_audit", ["login", "tls", "list_resources", "find_group", "get_resource_permissions", "permission_type", "logout"],
      "Print one line for every resource on which the group whose name is in PASSBOLT_GROUP has "
      "a permission of its own: the resource name, a tab character, then read, update or owner "
      "for the group's permission. Sorted by resource name (Python's default string order).",
      {"PASSBOLT_GROUP": GROUP},
      "- PASSBOLT_GROUP: the name of a Passbolt group\n"),
    t("move_and_revoke", ["login", "tls", "search", "move_resource", "find_user", "share_resource:revoke", "logout"],
      "Move the resource named exactly \"Twitter\" out of its folder, to the root (no folder). "
      "Then remove every access to it of the user whose username (email) is in "
      "PASSBOLT_SHARE_USER. The other permissions on it must not change.",
      {"PASSBOLT_SHARE_USER": "{users.betty.username}"},
      "- PASSBOLT_SHARE_USER: the username (email address) of another Passbolt user\n"),
    t("upsert_password", ["login", "tls", "search", "update_resource:secret", "create_resource", "reencrypt_shared", "logout"],
      "Make sure that exactly one resource named \"Bench Upsert\" exists, with the username "
      "\"svc-upsert\" and the password in PASSBOLT_NEW_PASSWORD: if a resource with that name "
      "exists, update it in place (keep it, its ID and its permissions); otherwise create it. "
      "Then print its ID, alone on one line.",
      {"PASSBOLT_NEW_PASSWORD": "upsert-Lovelace-77"},
      "- PASSBOLT_NEW_PASSWORD: the password to set\n",
      setup="after reset, ada creates Bench Upsert (old password) and shares it with betty, read (check.setup)"),
    t("read_many", ["login", "tls", "get_resource", "decrypt_secret", "errors:not_found", "logout"],
      "PASSBOLT_RESOURCE_IDS holds resource IDs separated by commas. For each ID, in that order, "
      "print one line: the ID, a tab character, then the decrypted password of that resource, or "
      "MISSING when no resource has that ID. Go on after a missing ID, and exit with status 0.",
      {"PASSBOLT_RESOURCE_IDS": "{resources.GitHub.id},3f1b2c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d,"
                                "{resources.Prod database.id}"},
      "- PASSBOLT_RESOURCE_IDS: resource IDs (UUIDs), separated by commas\n"),
    t("nested_folder", ["login", "tls", "find_folder", "create_folder:parent", "create_resource:folder", "json_input", "logout"],
      "Inside the existing folder named exactly \"Infrastructure\", create a folder named "
      "\"Bench Nested\". In that new folder, create one password resource for every entry of "
      "PASSBOLT_ITEMS, a JSON array of objects with the keys name, username and password. Then "
      "print the ID of the new folder, alone on one line.",
      {"PASSBOLT_ITEMS": '[{"name": "Bench Nested Redis", "username": "redis", "password": "rd-Hopper-1952"}, '
                         '{"name": "Bench Nested Kafka", "username": "kafka", "password": "kf-Lamarr-1942"}, '
                         '{"name": "Bench Nested Vault", "username": "vault", "password": "vt-Turing-1936"}]'},
      "- PASSBOLT_ITEMS: a JSON array of objects with the keys name, username and password\n"),
]
if sys.argv[4:] == ["hard"]:
    tasks = hard
class D(yaml.SafeDumper): pass
def str_rep(d, s):
    return d.represent_scalar("tag:yaml.org,2002:str", s, style="|" if "\n" in s else None)
D.add_representer(str, str_rep)
hdr = ("# sdk-agent-bench tasks (agent 3)" + (", hard set" if sys.argv[4:] == ["hard"] else "") + ". `statement` is exactly what the LLM sees after context.md.\n"
       "# `env`: variables given to the script; \"{a.b}\" is a path in infra/env.json (resolved by\n"
       "# check.task_env, key paths made absolute, booleans as \"1\"/\"0\"). `api`: what the task exercises.\n"
       "# Generated by gen_tasks.py: edit there.\n")
print(hdr + yaml.dump({"tasks": tasks}, Dumper=D, sort_keys=False, width=100, allow_unicode=True))
