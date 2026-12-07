"""Smoke test of sdk/after (package passbolt): import, login, list_resources, v4 create/read/delete."""
import json, sys, time
import passbolt

env = json.load(open(sys.argv[1]))
ada = env["users"]["ada"]
key = open(ada["private_key_path"]).read()
print("engine:", passbolt.openpgp_engine())
t = time.time()
with passbolt.Client.login(env["server_url"], key, ada["passphrase"],
                           tls_skip_verify=env["tls_skip_verify"]) as client:
    print("login ok", round(time.time() - t, 2), "s")
    resources = client.list_resources()
    print("list_resources():", len(resources))
    print("names:", sorted(v.name for v in client.list_resource_views()))
    print("metadata types settings:", client.get_metadata_types_settings())
    created = client.create_resource(passbolt.NewResource(name="sdk-smoke-after", username="x", password="p"))
    slugs = {t.id: t.slug for t in client.list_resource_types()}
    view = client.get_resource_view(created.id)
    print("created", created.id, "type", slugs.get(created.resource_type_id),
          "metadata (v5) present:", created.metadata is not None, "password ok:", view.password == "p")
    client.delete_resource(created.id)
    print("deleted")
