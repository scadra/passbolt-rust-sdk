"""Smoke test of sdk/before (module passbolt_ffi): import, login, list_resources, v4 create/delete."""
import json, sys, time
import passbolt_ffi

env = json.load(open(sys.argv[1]))
ada = env["users"]["ada"]
key = open(ada["private_key_path"]).read()
t = time.time()
client = passbolt_ffi.PassboltClient.login_with_options(
    env["server_url"], key, ada["passphrase"], env["tls_skip_verify"], None, None)
print("login ok", round(time.time() - t, 2), "s")
try:
    resources = client.list_resources(None, False, False)
    print("list_resources:", len(resources), sorted(r.id for r in resources)[:3])
    views = json.loads(client.list_resource_views(None, False))
    print("names:", sorted(v["name"] for v in views))
    created = client.create_resource(json.dumps({"name": "sdk-smoke-before", "username": "x", "password": "p"}))
    view = json.loads(client.get_resource_view(created.id))
    slugs = {t.id: t.slug for t in client.list_resource_types()}
    print("created", created.id, "type", slugs.get(created.resource_type_id), "password ok:", view["password"] == "p")
    client.delete_resource(created.id)
    print("deleted")
finally:
    client.logout()
