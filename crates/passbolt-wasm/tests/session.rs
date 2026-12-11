// Passbolt ~ Open source password manager for teams
// Copyright (c) Passbolt SA (https://www.passbolt.com)
//
// Licensed under GNU Affero General Public License version 3 of the or any later version.
// For full copyright and license information, please see the LICENSE
// Redistributions of files must retain the above copyright notice.
//
// @copyright     Copyright (c) Passbolt SA (https://www.passbolt.com)
// @license       https://opensource.org/licenses/AGPL-3.0 AGPL License
// @link          https://www.passbolt.com Passbolt(tm)
// @since         0.1.0

//! `PassboltSession` against a `fetch` answering the `GPGAuth` login as Passbolt does.
//! Run in Node: `cargo test -p passbolt-wasm --target wasm32-unknown-unknown`.

#![cfg(target_arch = "wasm32")]
// WASM is single-threaded: futures don't need Send.
#![allow(clippy::future_not_send)]

use passbolt_wasm::{
    encrypt_message, generate_password, generate_secret, get_key_fingerprint, is_passbolt_error,
    secret_strength, PassboltSession,
};
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;
use wasm_bindgen_test::wasm_bindgen_test;

const ADA_PRIVATE: &str = include_str!("../../passbolt-sdk/tests/fixtures/keys/ada_private.asc");
const ADA_PUBLIC: &str = include_str!("../../passbolt-sdk/tests/fixtures/keys/ada_public.asc");
const ADA_PASSPHRASE: &str = "ada-passphrase";
const ADA_ID: &str = "8b6c3a10-0000-4000-8000-00000000a0da";
const SERVER_URL: &str = "http://127.0.0.1:1";
const FOLDER_ID: &str = "5f6e7d8c-0000-4000-8000-0000000000f1";
const RESOURCE_ID: &str = "7a5b2c30-0000-4000-8000-0000000000e1";
const OTHER_RESOURCE_ID: &str = "7a5b2c30-0000-4000-8000-0000000000e2";
const BETTY_ID: &str = "8b6c3a10-0000-4000-8000-000000000be7";
const CAROL_ID: &str = "8b6c3a10-0000-4000-8000-0000000ca201";
const GROUP_ID: &str = "9c7d4b20-0000-4000-8000-000000000960";

const FOLDER: &str = include_str!("../../passbolt-sdk/tests/fixtures/data/folder.json");
const FAVORITE: &str = include_str!("../../passbolt-sdk/tests/fixtures/data/favorite.json");
const GROUP: &str = include_str!("../../passbolt-sdk/tests/fixtures/data/group.json");
const ROLES: &str = include_str!("../../passbolt-sdk/tests/fixtures/data/roles.json");
const USERS: &str = include_str!("../../passbolt-sdk/tests/fixtures/data/users.json");
const TAG: &str = include_str!("../../passbolt-sdk/tests/fixtures/data/tag.json");
const PASSWORD_EXPIRY_SETTINGS: &str =
    include_str!("../../passbolt-sdk/tests/fixtures/data/password_expiry_settings.json");
const METADATA_KEYS_SETTINGS: &str =
    include_str!("../../passbolt-sdk/tests/fixtures/data/metadata_keys_settings.json");
const RESOURCE_TYPES: &str =
    include_str!("../../passbolt-sdk/tests/fixtures/data/resource_types.json");
const PASSWORD_POLICIES: &str =
    include_str!("../../passbolt-sdk/tests/fixtures/data/password_policies.json");
const USER_DELETE_DRY_RUN_ERRORS: &str =
    include_str!("../../passbolt-sdk/tests/fixtures/data/user_delete_dry_run_errors.json");

/// The routes `fetch` answers after the login, and the requests it receives.
struct Passbolt {
    routes: js_sys::Array,
    fetch: JsValue,
}

impl Passbolt {
    /// Installs a `fetch` answering the `GPGAuth` login of ada and `/users/me.json`. As Node
    /// keeps no cookie, the session and `csrfToken` cookies it sets come back only if the
    /// client keeps them: without the session cookie, the server answers 403.
    async fn new() -> Self {
        let token = format!("gpgauthv1.3.0|36|{}|gpgauthv1.3.0", uuid::Uuid::new_v4());
        let challenge = encrypt_message(token.as_bytes(), vec![ADA_PUBLIC.into()])
            .await
            .unwrap();
        let factory = js_sys::Function::new_with_args(
            "challenge, userId, armoredKey, fingerprint, routes",
            r#"
            const answer = (status, body, headers = {}, cookies = []) => {
                const responseHeaders = new Headers({ "X-GPGAuth-Version": "1.3.0", ...headers });
                for (const cookie of cookies) responseHeaders.append("Set-Cookie", cookie);
                return new Response(
                    JSON.stringify({
                        header: { status: status < 400 ? "success" : "error", message: "" },
                        body,
                    }),
                    { status, headers: responseHeaders },
                );
            };
            const sessionCookies = ["passbolt_session=ada-session; path=/; HttpOnly", "csrfToken=ada-csrf; path=/"];
            const step = (authenticated, progress, headers) => ({
                "X-GPGAuth-Authenticated": authenticated,
                "X-GPGAuth-Progress": progress,
                ...headers,
            });
            const requests = [];
            const fetch = async (input, init) => {
                const request = new Request(input, init);
                const text = request.method === "GET" ? "" : await request.text();
                const url = new URL(request.url);
                if (url.pathname === "/auth/login.json") {
                    return text.includes("user_token_result")
                        ? answer(
                              200,
                              { user: { id: userId } },
                              step("true", "complete", { "X-GPGAuth-Refer": "/" }),
                              sessionCookies,
                          )
                        : answer(200, null, step("false", "stage1", {
                              "X-GPGAuth-User-Auth-Token": encodeURIComponent(challenge),
                          }));
                }
                if (!(request.headers.get("cookie") ?? "").includes("passbolt_session=ada-session")) {
                    return answer(403, null);
                }
                if (url.pathname === "/users/me.json") {
                    return answer(200, {
                        id: userId,
                        username: "ada@passbolt.test",
                        gpgkey: { armored_key: armoredKey, fingerprint },
                    });
                }
                let body = null;
                try { body = JSON.parse(text); } catch {}
                requests.push({
                    method: request.method,
                    path: url.pathname,
                    query: decodeURIComponent(url.search.slice(1)),
                    csrfToken: request.headers.get("x-csrf-token"),
                    body,
                });
                const route = routes.find(
                    (route) => route.method === request.method && route.path === url.pathname,
                );
                return route ? answer(route.status, route.body) : answer(404, null);
            };
            fetch.requests = requests;
            return fetch;
            "#,
        );
        let routes = js_sys::Array::new();
        let arguments: js_sys::Array = [
            JsValue::from_str(&challenge),
            JsValue::from_str(ADA_ID),
            JsValue::from_str(ADA_PUBLIC),
            JsValue::from_str(&get_key_fingerprint(ADA_PRIVATE).unwrap()),
            routes.clone().into(),
        ]
        .into_iter()
        .collect();
        let fetch = factory.apply(&JsValue::NULL, &arguments).unwrap();
        js_sys::Reflect::set(&js_sys::global(), &"fetch".into(), &fetch).unwrap();
        Self { routes, fetch }
    }

    fn on(&self, http_method: &str, url_path: &str, body: &Value) {
        self.on_status(http_method, url_path, 200, body);
    }

    /// From 400, an error answer as the server sends it: an `error` header, the failure in `body`.
    fn on_status(&self, http_method: &str, url_path: &str, status: u16, body: &Value) {
        let route =
            json!({"method": http_method, "path": url_path, "status": status, "body": body});
        self.routes.push(&from_json(&route));
    }

    /// Logs in as Node does: no CSRF token provider, no `document.cookie`.
    async fn login(&self) -> PassboltSession {
        let session = PassboltSession::login(
            SERVER_URL.into(),
            ADA_PRIVATE.into(),
            ADA_PASSPHRASE.into(),
            None,
        )
        .await;
        ok(session)
    }

    fn received(&self, http_method: &str, url_path: &str) -> Vec<Value> {
        let requests = js_sys::Reflect::get(&self.fetch, &"requests".into()).unwrap();
        let Value::Array(requests) = to_json(&requests) else {
            panic!("the requests are not an array")
        };
        requests
            .into_iter()
            .filter(|request| request["method"] == http_method && request["path"] == url_path)
            .collect()
    }

    fn requests(&self, http_method: &str, url_path: &str) -> Vec<Value> {
        self.received(http_method, url_path)
            .into_iter()
            .map(|request| request["body"].clone())
            .collect()
    }

    fn queries(&self, http_method: &str, url_path: &str) -> Vec<Value> {
        self.received(http_method, url_path)
            .into_iter()
            .map(|request| request["query"].clone())
            .collect()
    }
}

/// The value, or a panic with the message of the JS error.
fn ok<T>(result: Result<T, JsValue>) -> T {
    result.unwrap_or_else(|error| panic!("{}", message(&error)))
}

fn message(error: &JsValue) -> String {
    js_sys::Reflect::get(error, &"message".into())
        .unwrap()
        .as_string()
        .unwrap_or_default()
}

/// The `code` of a `PassboltError`.
fn code(error: &JsValue) -> String {
    js_sys::Reflect::get(error, &"code".into())
        .unwrap()
        .as_string()
        .unwrap_or_default()
}

fn to_json(value: &JsValue) -> Value {
    let text = js_sys::JSON::stringify(value).unwrap();
    serde_json::from_str(&String::from(text)).unwrap()
}

fn from_json(value: &Value) -> JsValue {
    js_sys::JSON::parse(&value.to_string()).unwrap()
}

fn fixture(json: &str) -> Value {
    serde_json::from_str(json).unwrap()
}

#[wasm_bindgen_test]
async fn a_folder_is_created_at_the_root() {
    let passbolt = Passbolt::new().await;
    passbolt.on("POST", "/folders.json", &fixture(FOLDER));

    let folder = ok(passbolt
        .login()
        .await
        .create_folder("Ops".into(), None)
        .await);

    assert_eq!(to_json(&folder)["id"], FOLDER_ID);
    let created = &passbolt.requests("POST", "/folders.json")[0];
    assert_eq!(created["name"], "Ops");
    assert_eq!(created["folder_parent_id"], Value::Null);
}

#[wasm_bindgen_test]
async fn a_folder_is_renamed() {
    let passbolt = Passbolt::new().await;
    let folder_path = format!("/folders/{FOLDER_ID}.json");
    passbolt.on("PUT", &folder_path, &fixture(FOLDER));

    ok(passbolt
        .login()
        .await
        .rename_folder(FOLDER_ID.into(), "Infra".into())
        .await);

    assert_eq!(
        passbolt.requests("PUT", &folder_path),
        [json!({"name": "Infra"})]
    );
}

#[wasm_bindgen_test]
async fn a_folder_is_deleted_with_its_content() {
    let passbolt = Passbolt::new().await;
    let folder_path = format!("/folders/{FOLDER_ID}.json");
    passbolt.on("DELETE", &folder_path, &Value::Null);

    ok(passbolt
        .login()
        .await
        .delete_folder_with_content(FOLDER_ID.into())
        .await);

    assert_eq!(passbolt.queries("DELETE", &folder_path), ["cascade=1"]);
}

#[wasm_bindgen_test]
async fn the_folder_tree_nests_a_folder_in_its_parent() {
    let passbolt = Passbolt::new().await;
    let mut child = fixture(FOLDER);
    child["id"] = json!("5f6e7d8c-0000-4000-8000-0000000000f2");
    child["name"] = json!("Databases");
    child["folder_parent_id"] = json!(FOLDER_ID);
    passbolt.on("GET", "/folders.json", &json!([fixture(FOLDER), child]));

    let tree = ok(passbolt.login().await.get_folder_tree().await);

    let tree = to_json(&tree);
    assert_eq!(tree.as_array().map(Vec::len), Some(1));
    assert_eq!(tree[0]["folder"]["name"], "Ops");
    assert_eq!(tree[0]["children"][0]["folder"]["name"], "Databases");
}

#[wasm_bindgen_test]
async fn the_session_gives_the_user_and_the_server() {
    let passbolt = Passbolt::new().await;

    let session = passbolt.login().await;

    assert_eq!(session.user_id(), ADA_ID);
    assert_eq!(session.base_url(), SERVER_URL);
}

#[wasm_bindgen_test]
async fn the_session_sends_its_requests_with_the_given_fetch() {
    let passbolt = Passbolt::new().await;
    passbolt.on("GET", "/folders.json", &json!([]));
    let global_fetch =
        js_sys::Function::new_no_args("return Promise.reject(new Error('the global fetch'));");
    js_sys::Reflect::set(&js_sys::global(), &"fetch".into(), &global_fetch).unwrap();
    let options = js_sys::Object::new();
    js_sys::Reflect::set(&options, &"fetch".into(), &passbolt.fetch).unwrap();

    let session = ok(PassboltSession::login(
        SERVER_URL.into(),
        ADA_PRIVATE.into(),
        ADA_PASSPHRASE.into(),
        Some(options.unchecked_into()),
    )
    .await);
    ok(session.list_folders(JsValue::UNDEFINED).await);

    assert_eq!(passbolt.received("GET", "/folders.json").len(), 1);
}

#[wasm_bindgen_test]
async fn the_favorite_resources_are_listed() {
    let passbolt = Passbolt::new().await;
    passbolt.on("GET", "/resources.json", &json!([]));

    ok(passbolt
        .login()
        .await
        .list_resources(from_json(&json!({"favoritesOnly": true})))
        .await);

    let query = passbolt.queries("GET", "/resources.json")[0].to_string();
    assert!(query.contains("filter[is-favorite]=1"), "{query}");
    assert!(!query.contains("is-owned-by-me"), "{query}");
}

#[wasm_bindgen_test]
async fn a_misspelled_filter_is_refused_before_the_request() {
    let passbolt = Passbolt::new().await;

    let listed = passbolt
        .login()
        .await
        .list_resources(from_json(&json!({"favoriteOnly": true})))
        .await;

    let Err(error) = listed else {
        panic!("listed with a misspelled filter")
    };
    assert_eq!(code(&error), "INVALID_ARGUMENT");
    assert_eq!(
        passbolt.received("GET", "/resources.json"),
        Vec::<Value>::new()
    );
}

#[wasm_bindgen_test]
async fn a_missing_resource_throws_a_not_found_passbolt_error() {
    let passbolt = Passbolt::new().await;

    let resource = passbolt
        .login()
        .await
        .get_resource(RESOURCE_ID.into())
        .await;

    let Err(error) = resource else {
        panic!("got a missing resource")
    };
    assert!(is_passbolt_error(error.clone()));
    assert!(error.is_instance_of::<js_sys::Error>());
    assert_eq!(code(&error), "NOT_FOUND");
}

#[wasm_bindgen_test]
async fn a_resource_is_added_to_the_favorites() {
    let passbolt = Passbolt::new().await;
    passbolt.on(
        "POST",
        &format!("/favorites/resource/{RESOURCE_ID}.json"),
        &fixture(FAVORITE),
    );

    let favorite = ok(passbolt
        .login()
        .await
        .add_favorite(RESOURCE_ID.into())
        .await);

    assert_eq!(to_json(&favorite)["foreign_key"], RESOURCE_ID);
}

#[wasm_bindgen_test]
async fn resources_are_deleted_one_by_one() {
    let passbolt = Passbolt::new().await;
    for id in [RESOURCE_ID, OTHER_RESOURCE_ID] {
        passbolt.on("DELETE", &format!("/resources/{id}.json"), &Value::Null);
    }

    ok(passbolt
        .login()
        .await
        .delete_resources(vec![RESOURCE_ID.into(), OTHER_RESOURCE_ID.into()])
        .await);

    for id in [RESOURCE_ID, OTHER_RESOURCE_ID] {
        let deleted = passbolt.received("DELETE", &format!("/resources/{id}.json"));
        assert_eq!(deleted.len(), 1, "{id}");
    }
}

#[wasm_bindgen_test]
async fn a_user_is_created_with_the_id_of_their_role() {
    let passbolt = Passbolt::new().await;
    passbolt.on("GET", "/roles.json", &fixture(ROLES));
    passbolt.on("POST", "/users.json", &fixture(USERS)["betty"]);

    ok(passbolt
        .login()
        .await
        .create_user(from_json(&json!({
            "username": "betty@passbolt.test",
            "firstName": "Betty",
            "lastName": "Test",
        })))
        .await);

    let created = &passbolt.requests("POST", "/users.json")[0];
    assert_eq!(created["username"], "betty@passbolt.test");
    assert_eq!(created["role_id"], "a58de6d3-f52c-5080-b79b-a601a647ac85");
    assert_eq!(
        created["profile"],
        json!({"first_name": "Betty", "last_name": "Test"})
    );
}

#[wasm_bindgen_test]
async fn a_group_is_created_with_its_managers_and_members() {
    let passbolt = Passbolt::new().await;
    passbolt.on("POST", "/groups.json", &fixture(GROUP));

    ok(passbolt
        .login()
        .await
        .create_group(from_json(&json!({
            "name": "Ops",
            "memberIds": [BETTY_ID],
            "managerIds": [ADA_ID],
        })))
        .await);

    let memberships: Vec<(Value, Value)> = passbolt.requests("POST", "/groups.json")[0]
        ["groups_users"]
        .as_array()
        .unwrap()
        .iter()
        .map(|membership| {
            (
                membership["user_id"].clone(),
                membership["is_admin"].clone(),
            )
        })
        .collect();
    assert_eq!(
        memberships,
        [
            (json!(ADA_ID), json!(true)),
            (json!(BETTY_ID), json!(false))
        ]
    );
}

#[wasm_bindgen_test]
async fn a_group_is_renamed() {
    let passbolt = Passbolt::new().await;
    let group_path = format!("/groups/{GROUP_ID}.json");
    passbolt.on("GET", &group_path, &fixture(GROUP));
    passbolt.on("PUT", &group_path, &fixture(GROUP));

    ok(passbolt
        .login()
        .await
        .update_group(GROUP_ID.into(), from_json(&json!({"name": "Infra"})))
        .await);

    assert_eq!(
        passbolt.requests("PUT", &group_path),
        [json!({"name": "Infra"})]
    );
}

#[wasm_bindgen_test]
async fn the_delete_blockers_of_a_user_are_listed() {
    let passbolt = Passbolt::new().await;
    passbolt.on_status(
        "DELETE",
        &format!("/users/{BETTY_ID}/dry-run.json"),
        400,
        &fixture(USER_DELETE_DRY_RUN_ERRORS),
    );

    let blockers = ok(passbolt
        .login()
        .await
        .user_delete_blockers(BETTY_ID.into())
        .await);

    let blockers = to_json(&blockers);
    assert_eq!(blockers["resources"].as_array().map(Vec::len), Some(2));
    assert_eq!(blockers["groups"][0]["name"], "Ops");
    assert_eq!(
        blockers["groups_to_delete"],
        json!(["9c7d4b20-0000-4000-8000-000000000961"])
    );
}

#[wasm_bindgen_test]
async fn a_user_without_blockers_is_deleted_without_transfer() {
    let passbolt = Passbolt::new().await;
    let user_path = format!("/users/{BETTY_ID}.json");
    passbolt.on(
        "DELETE",
        &format!("/users/{BETTY_ID}/dry-run.json"),
        &Value::Null,
    );
    passbolt.on("DELETE", &user_path, &Value::Null);

    ok(passbolt
        .login()
        .await
        .delete_user_with_transfer(BETTY_ID.into(), CAROL_ID.into())
        .await);

    assert_eq!(passbolt.requests("DELETE", &user_path), [Value::Null]);
}

#[wasm_bindgen_test]
async fn a_blocked_user_gives_what_they_own_to_their_successor() {
    let passbolt = Passbolt::new().await;
    let user_path = format!("/users/{BETTY_ID}.json");
    passbolt.on_status(
        "DELETE",
        &format!("/users/{BETTY_ID}/dry-run.json"),
        400,
        &fixture(USER_DELETE_DRY_RUN_ERRORS),
    );
    passbolt.on("DELETE", &user_path, &Value::Null);

    ok(passbolt
        .login()
        .await
        .delete_user_with_transfer(BETTY_ID.into(), CAROL_ID.into())
        .await);

    assert_eq!(
        passbolt.requests("DELETE", &user_path),
        [json!({"transfer": {
            "owners": [
                {"id": "3e4f5a60-0000-4000-8000-0000000000a2", "aco_foreign_key": RESOURCE_ID},
                {"id": "3e4f5a60-0000-4000-8000-0000000000b2", "aco_foreign_key": OTHER_RESOURCE_ID}
            ],
            "managers": [{"id": "6d8e9f10-0000-4000-8000-0000000000c2", "group_id": GROUP_ID}]
        }})]
    );
}

#[wasm_bindgen_test]
async fn a_successor_without_access_is_refused_before_the_deletion() {
    let passbolt = Passbolt::new().await;
    let user_path = format!("/users/{BETTY_ID}.json");
    passbolt.on_status(
        "DELETE",
        &format!("/users/{BETTY_ID}/dry-run.json"),
        400,
        &fixture(USER_DELETE_DRY_RUN_ERRORS),
    );

    let deletion = passbolt
        .login()
        .await
        .delete_user_with_transfer(BETTY_ID.into(), ADA_ID.into())
        .await;

    assert!(deletion.is_err());
    assert_eq!(passbolt.requests("DELETE", &user_path), Vec::<Value>::new());
}

#[wasm_bindgen_test]
async fn the_tags_of_a_resource_are_replaced() {
    let passbolt = Passbolt::new().await;
    let tags_path = format!("/tags/{RESOURCE_ID}.json");
    passbolt.on("POST", &tags_path, &json!([fixture(TAG)]));

    let tags = ok(passbolt
        .login()
        .await
        .set_resource_tags(RESOURCE_ID.into(), vec!["prod".into()])
        .await);

    assert_eq!(to_json(&tags)[0]["slug"], "prod");
    assert_eq!(
        passbolt.requests("POST", &tags_path),
        [json!({"tags": ["prod"]})]
    );
}

#[wasm_bindgen_test]
async fn the_password_expiry_settings_are_saved_from_a_js_object() {
    let passbolt = Passbolt::new().await;
    passbolt.on(
        "POST",
        "/password-expiry/settings.json",
        &fixture(PASSWORD_EXPIRY_SETTINGS),
    );
    let settings = from_json(&json!({
        "default_expiry_period": 90,
        "policy_override": false,
        "automatic_expiry": true,
        "automatic_update": true
    }));

    let saved = ok(passbolt
        .login()
        .await
        .save_password_expiry_settings(settings)
        .await);

    assert_eq!(to_json(&saved)["default_expiry_period"], 90);
    let sent = &passbolt.requests("POST", "/password-expiry/settings.json")[0];
    assert_eq!(sent["default_expiry_period"], 90);
    assert_eq!(sent["automatic_expiry"], true);
}

#[wasm_bindgen_test]
async fn invalid_password_expiry_settings_are_refused_before_the_request() {
    let passbolt = Passbolt::new().await;

    let saved = passbolt
        .login()
        .await
        .save_password_expiry_settings(from_json(&json!({"default_expiry_period": "soon"})))
        .await;

    let Err(error) = saved else {
        panic!("saved invalid settings")
    };
    assert!(message(&error).contains("Invalid settings"));
    assert_eq!(code(&error), "INVALID_ARGUMENT");
    assert_eq!(
        passbolt.received("POST", "/password-expiry/settings.json"),
        Vec::<Value>::new()
    );
}

#[wasm_bindgen_test]
async fn the_resource_types_are_listed_with_their_schema() {
    let passbolt = Passbolt::new().await;
    passbolt.on("GET", "/resource-types.json", &fixture(RESOURCE_TYPES));

    let resource_types = ok(passbolt.login().await.list_resource_types().await);

    let resource_types = to_json(&resource_types);
    assert_eq!(resource_types[0]["slug"], "password-string");
    assert_eq!(
        resource_types[0]["definition"]["resource"]["required"],
        json!(["name"])
    );
}

#[wasm_bindgen_test]
async fn the_metadata_keys_settings_are_saved() {
    let passbolt = Passbolt::new().await;
    passbolt.on(
        "POST",
        "/metadata/keys/settings.json",
        &fixture(METADATA_KEYS_SETTINGS),
    );
    let settings = from_json(&json!({
        "allow_usage_of_personal_keys": false,
        "zero_knowledge_key_share": false
    }));

    ok(passbolt
        .login()
        .await
        .save_metadata_keys_settings(settings)
        .await);

    assert_eq!(
        passbolt.requests("POST", "/metadata/keys/settings.json"),
        [json!({"allow_usage_of_personal_keys": false, "zero_knowledge_key_share": false})]
    );
}

#[wasm_bindgen_test]
async fn a_change_sends_the_csrf_token_of_the_cookie() {
    let passbolt = Passbolt::new().await;
    passbolt.on("POST", "/folders.json", &fixture(FOLDER));

    ok(passbolt
        .login()
        .await
        .create_folder("Ops".into(), None)
        .await);

    let created = &passbolt.received("POST", "/folders.json")[0];
    assert_eq!(created["csrfToken"], "ada-csrf");
}

/// OpenPGP.js as the interop tests install it (`npm ci --prefix tests/interop`).
async fn openpgp_js() -> JsValue {
    let path = format!(
        "file://{}/../../tests/interop/node_modules/openpgp/dist/node/openpgp.mjs",
        env!("CARGO_MANIFEST_DIR")
    );
    let import = js_sys::Function::new_with_args("path", "return import(path)");
    let module = import.call1(&JsValue::NULL, &path.into()).unwrap();
    wasm_bindgen_futures::JsFuture::from(js_sys::Promise::from(module))
        .await
        .unwrap()
}

#[wasm_bindgen_test]
async fn a_session_on_openpgp_js_reads_what_rpgp_wrote() {
    let passbolt = Passbolt::new().await;
    passbolt.on("GET", "/resource-types.json", &fixture(RESOURCE_TYPES));
    let options = js_sys::Object::new();
    js_sys::Reflect::set(&options, &"openpgp".into(), &openpgp_js().await).unwrap();
    let rpgp = passbolt_sdk::OpenPgp::rpgp();
    let ada_public = rpgp.parse_public_key(ADA_PUBLIC).unwrap();
    let secret = passbolt_sdk::crypto::encrypt_message(br#"{"password":"s3cret"}"#, &[&ada_public])
        .await
        .unwrap();

    // The login decrypts the challenge and checks the key with OpenPGP.js.
    let session = ok(PassboltSession::login(
        SERVER_URL.into(),
        ADA_PRIVATE.into(),
        ADA_PASSPHRASE.into(),
        Some(options.unchecked_into()),
    )
    .await);
    let resource = from_json(&json!({"id": RESOURCE_ID, "secrets": [{"data": secret}]}));
    let decrypted = to_json(&ok(session.decrypt_resource_secret(resource).await));

    assert_eq!(decrypted["password"], "s3cret");
}

#[wasm_bindgen_test]
async fn the_password_policies_generate_the_secret_of_the_organization() {
    let passbolt = Passbolt::new().await;
    passbolt.on(
        "GET",
        "/password-policies/settings.json",
        &fixture(PASSWORD_POLICIES),
    );
    let policies = ok(passbolt.login().await.get_password_policies().await);

    let secret = ok(generate_secret(policies.clone()));

    assert_eq!(to_json(&policies)["default_generator"], "passphrase");
    // 6 camelcase words joined by `-`.
    assert!(
        secret.chars().next().is_some_and(char::is_uppercase),
        "{secret}"
    );
    assert!(secret.matches('-').count() >= 5, "{secret}");
}

#[wasm_bindgen_test]
fn a_password_is_generated_from_the_settings_given_only() {
    let settings = from_json(&json!({"length": 32, "mask_char1": false}));

    let password = ok(generate_password(Some(settings)));

    assert_eq!(password.chars().count(), 32);
    assert!(
        !password.contains(['#', '$', '%', '&', '@', '^', '~']),
        "{password}"
    );
}

#[wasm_bindgen_test]
fn a_password_without_settings_has_the_length_of_the_extension() {
    let password = ok(generate_password(None));

    assert_eq!(password.chars().count(), 18);
}

#[wasm_bindgen_test]
fn settings_that_cannot_generate_throw_an_invalid_argument() {
    let settings = from_json(&json!({"length": 4}));

    let error = generate_password(Some(settings)).unwrap_err();

    assert_eq!(code(&error), "INVALID_ARGUMENT");
}

#[wasm_bindgen_test]
fn the_strength_has_the_ids_of_the_extension() {
    let strength = ok(secret_strength("Passbolt"));

    assert_eq!(strength.as_string().as_deref(), Some("very-weak"));
    assert_eq!(
        ok(secret_strength("")).as_string().as_deref(),
        Some("not_available")
    );
}

/// The options of a session the browser already holds: a `fetch` sending its cookie, as the
/// browser does, and refusing any login; the `csrfToken` cookie, as `browser.cookies` gives it.
fn browser_session(passbolt: &Passbolt) -> JsValue {
    let factory = js_sys::Function::new_with_args(
        "fetch",
        r#"
        return {
            fetch: (input, init = {}) => {
                if (new URL(input).pathname === "/auth/login.json") {
                    throw new Error("a resumed session never logs in");
                }
                const headers = new Headers(init.headers ?? {});
                headers.set("cookie", "passbolt_session=ada-session; csrfToken=ada-csrf");
                return fetch(input, { ...init, headers });
            },
            csrfTokenProvider: () => Promise.resolve("ada-csrf"),
        };
        "#,
    );
    factory.call1(&JsValue::NULL, &passbolt.fetch).unwrap()
}

async fn resume(passbolt: &Passbolt, passphrase: Option<&str>) -> Result<PassboltSession, JsValue> {
    PassboltSession::resume(
        SERVER_URL.into(),
        ADA_PRIVATE.into(),
        passphrase.map(Into::into),
        Some(browser_session(passbolt).unchecked_into()),
    )
    .await
}

#[wasm_bindgen_test]
async fn a_session_the_browser_holds_is_resumed_without_a_login() {
    let passbolt = Passbolt::new().await;

    let session = ok(resume(&passbolt, Some(ADA_PASSPHRASE)).await);

    assert_eq!(session.user_id(), ADA_ID);
    assert!(!session.is_locked());
}

#[wasm_bindgen_test]
async fn a_session_resumed_without_passphrase_is_locked_until_unlocked() {
    let passbolt = Passbolt::new().await;
    let session = ok(resume(&passbolt, None).await);

    let wrong = session
        .unlock("not the passphrase".into())
        .await
        .unwrap_err();
    ok(session.unlock(ADA_PASSPHRASE.into()).await);

    assert_eq!(code(&wrong), "WRONG_PASSPHRASE");
    assert!(!session.is_locked());
}

#[wasm_bindgen_test]
async fn an_endpoint_the_sdk_does_not_model_is_called_with_the_session() {
    let passbolt = Passbolt::new().await;
    passbolt.on("GET", "/rbacs/me.json", &json!([{"id": "r1"}]));
    passbolt.on("POST", "/comments/resource/x.json", &json!({"id": "c1"}));
    let session = ok(resume(&passbolt, Some(ADA_PASSPHRASE)).await);

    let rules = ok(session
        .request(
            "GET".into(),
            "/rbacs/me.json?contain[ui_action]=1".into(),
            None,
        )
        .await);
    let created = ok(session
        .request(
            "post".into(),
            "/comments/resource/x.json".into(),
            Some(from_json(&json!({"content": "hi"})).unchecked_into()),
        )
        .await);

    assert_eq!(to_json(&rules), json!([{"id": "r1"}]));
    assert_eq!(to_json(&created), json!({"id": "c1"}));
    let sent = &passbolt.received("POST", "/comments/resource/x.json")[0];
    assert_eq!(sent["body"], json!({"content": "hi"}));
    assert_eq!(sent["csrfToken"], "ada-csrf");
}

#[wasm_bindgen_test]
async fn a_raw_request_gives_the_answer_as_the_server_sent_it() {
    let passbolt = Passbolt::new().await;
    passbolt.on_status("GET", "/missing.json", 404, &json!(null));
    let session = ok(resume(&passbolt, Some(ADA_PASSPHRASE)).await);

    let answer = ok(session
        .request_raw("GET".into(), "/missing.json".into(), None, None)
        .await);

    let status = js_sys::Reflect::get(&answer, &"status".into()).unwrap();
    let body: js_sys::Uint8Array = js_sys::Reflect::get(&answer, &"body".into())
        .unwrap()
        .unchecked_into();
    assert_eq!(status.as_f64(), Some(404.0));
    assert!(String::from_utf8(body.to_vec())
        .unwrap()
        .contains("\"error\""));
}

#[wasm_bindgen_test]
async fn the_cache_of_a_session_is_imported_by_the_next_one_of_the_user_only() {
    let passbolt = Passbolt::new().await;
    let first = ok(resume(&passbolt, Some(ADA_PASSPHRASE)).await);
    let cache = ok(first.export_session_cache());
    let next = ok(resume(&passbolt, Some(ADA_PASSPHRASE)).await);

    ok(next.import_session_cache(cache.clone()));
    let other = next
        .import_session_cache(cache.replace(ADA_ID, BETTY_ID))
        .unwrap_err();

    assert_eq!(code(&other), "INVALID_ARGUMENT");
}

#[wasm_bindgen_test]
async fn the_rules_of_the_role_of_the_user_are_read() {
    let passbolt = Passbolt::new().await;
    passbolt.on(
        "GET",
        "/rbacs/me.json",
        &json!([{
            "id": "r1", "role_id": "role", "foreign_model": "UiAction", "foreign_id": "a1",
            "control_function": "Deny", "ui_action": {"id": "a1", "name": "Users.viewWorkspace"},
        }]),
    );
    let session = passbolt.login().await;

    let rules = to_json(&ok(session.get_my_rbacs().await));

    assert_eq!(rules[0]["control_function"], "Deny");
    assert_eq!(rules[0]["ui_action"]["name"], "Users.viewWorkspace");
}

#[wasm_bindgen_test]
async fn the_settings_of_the_history_of_secrets_are_read() {
    let passbolt = Passbolt::new().await;
    passbolt.on(
        "GET",
        "/secret-revisions/settings.json",
        &json!({"max_revisions": 5, "allow_sharing_revisions": false}),
    );
    let session = passbolt.login().await;

    let settings = to_json(&ok(session.get_secret_revisions_settings().await));

    assert_eq!(
        settings,
        json!({"max_revisions": 5, "allow_sharing_revisions": false})
    );
}

#[wasm_bindgen_test]
async fn the_invitation_to_back_up_the_key_is_due_until_put_off() {
    let passbolt = Passbolt::new().await;
    passbolt.on(
        "GET",
        "/account-recovery/organization-policies.json",
        &json!({"policy": "mandatory", "public_key_id": null}),
    );
    let session = passbolt.login().await;

    let due = ok(session.account_recovery_invitation_due().await);
    session.postpone_account_recovery_invitation();

    assert!(due);
    assert!(!ok(session.account_recovery_invitation_due().await));
}
