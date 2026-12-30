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
// @since         0.1.1

//! A wiremock Passbolt, and calls of the PHP library as PHP makes them.

#![allow(dead_code)] // each test file uses part of it

use futures_executor::block_on;
use passbolt_sdk::crypto;
use serde_json::{json, Value};
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

pub const ADA_PRIVATE: &str =
    include_str!("../../../passbolt-sdk/tests/fixtures/keys/ada_private.asc");
pub const ADA_PUBLIC: &str =
    include_str!("../../../passbolt-sdk/tests/fixtures/keys/ada_public.asc");
pub const ADA_PASSPHRASE: &str = "ada-passphrase";
pub const SERVER_PRIVATE: &str =
    include_str!("../../../passbolt-sdk/tests/fixtures/keys/server_private.asc");
pub const SERVER_PUBLIC: &str =
    include_str!("../../../passbolt-sdk/tests/fixtures/keys/server_public.asc");
pub const ADA_ID: &str = "8b6c3a10-0000-4000-8000-00000000a0da";

/// The response of the PHP library to `{op, session, args}`.
pub fn call(op: &str, session: Option<u64>, args: Value) -> Value {
    let mut request = json!({ "op": op, "session": session });
    request["args"] = args;
    serde_json::from_slice(&passbolt_php::call(request.to_string().as_bytes())).unwrap()
}

/// The value of a response that succeeded.
pub fn ok(mut response: Value) -> Value {
    assert!(response.get("error").is_none(), "{response}");
    response["ok"].take()
}

/// The error of a response that failed.
pub fn error(mut response: Value) -> Value {
    assert!(response.get("ok").is_none(), "{response}");
    response["error"].take()
}

/// A wiremock Passbolt and the runtime serving it: the library blocks on its own runtime.
pub struct Passbolt {
    runtime: tokio::runtime::Runtime,
    server: MockServer,
}

impl Passbolt {
    pub fn new() -> Self {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let server = runtime.block_on(MockServer::start());
        let passbolt = Self { runtime, server };
        passbolt.answer_login();
        passbolt
    }

    pub fn uri(&self) -> String {
        self.server.uri()
    }

    pub fn on(&self, http_method: &str, url_path: &str, body: &Value) {
        self.on_status(http_method, url_path, 200, body);
    }

    pub fn on_status(&self, http_method: &str, url_path: &str, status: u16, body: &Value) {
        let mock = Mock::given(method(http_method))
            .and(path(url_path))
            .respond_with(ResponseTemplate::new(status).set_body_json(envelope(body)));
        self.runtime.block_on(mock.mount(&self.server));
    }

    /// An error answer, as the server sends it.
    pub fn on_error(&self, http_method: &str, url_path: &str, status: u16, body: &Value) {
        let mock = Mock::given(method(http_method))
            .and(path(url_path))
            .respond_with(ResponseTemplate::new(status).set_body_json(json!({
                "header": {"status": "error", "message": "The operation failed."},
                "body": body
            })));
        self.runtime.block_on(mock.mount(&self.server));
    }

    fn received_requests(&self, http_method: &str, url_path: &str) -> Vec<Request> {
        self.runtime
            .block_on(self.server.received_requests())
            .unwrap_or_default()
            .into_iter()
            .filter(|request| {
                request.method.as_str() == http_method && request.url.path() == url_path
            })
            .collect()
    }

    /// The bodies the server received for `http_method` on `url_path`.
    pub fn requests(&self, http_method: &str, url_path: &str) -> Vec<Value> {
        self.received_requests(http_method, url_path)
            .into_iter()
            .map(|request| serde_json::from_slice(&request.body).unwrap_or(Value::Null))
            .collect()
    }

    /// The query strings the server received for `http_method` on `url_path`.
    pub fn queries(&self, http_method: &str, url_path: &str) -> Vec<String> {
        self.received_requests(http_method, url_path)
            .into_iter()
            .map(|request| request.url.query().unwrap_or_default().to_owned())
            .collect()
    }

    pub fn received(&self, http_method: &str, url_path: &str) -> usize {
        self.requests(http_method, url_path).len()
    }

    /// The answer of `login` for ada.
    pub fn login(&self) -> Value {
        ok(call(
            "login",
            None,
            json!({
                "serverUrl": self.uri(),
                "privateKeyArmored": ADA_PRIVATE,
                "passphrase": ADA_PASSPHRASE,
            }),
        ))
    }

    /// The session of ada.
    pub fn session(&self) -> u64 {
        self.login()["session"].as_u64().unwrap()
    }

    /// `GPGAuth` stage 1 then 2, and the CSRF cookie on the first GET.
    fn answer_login(&self) {
        let token = format!("gpgauthv1.3.0|36|{}|gpgauthv1.3.0", uuid::Uuid::new_v4());
        let ada_key = crypto::parse_public_key(ADA_PUBLIC).unwrap();
        let challenge = block_on(crypto::encrypt_message(token.as_bytes(), &[&ada_key])).unwrap();
        let stage_2 = Mock::given(method("POST"))
            .and(path("/auth/login.json"))
            .and(body_string_contains("user_token_result"))
            .respond_with(
                gpgauth("true", "complete")
                    .insert_header("X-GPGAuth-Refer", "/")
                    .set_body_json(envelope(&json!({"user": {"id": ADA_ID}}))),
            )
            .with_priority(1);
        let stage_1 = Mock::given(method("POST"))
            .and(path("/auth/login.json"))
            .respond_with(
                gpgauth("false", "stage1")
                    .insert_header(
                        "X-GPGAuth-User-Auth-Token",
                        php_quotemeta_urlencode(&challenge),
                    )
                    .set_body_json(envelope(&Value::Null)),
            )
            .with_priority(2);
        let me = Mock::given(method("GET"))
            .and(path("/users/me.json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Set-Cookie", "csrfToken=csrf-test-token; Path=/")
                    .set_body_json(envelope(&ada())),
            );
        for mock in [stage_2, stage_1, me] {
            self.runtime.block_on(mock.mount(&self.server));
        }
    }

    /// `GPGAuth` stage 0 as the server answers it: the key and the decrypted token.
    pub fn answer_server_verification(&self) {
        let key = Mock::given(method("GET"))
            .and(path("/auth/verify.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(envelope(&json!({
                "fingerprint": crypto::public_key_fingerprint(SERVER_PUBLIC).unwrap(),
                "keydata": SERVER_PUBLIC,
            }))));
        let token = Mock::given(method("POST"))
            .and(path("/auth/verify.json"))
            .respond_with(DecryptingServer);
        for mock in [key, token] {
            self.runtime.block_on(mock.mount(&self.server));
        }
    }
}

/// The server's stage 0: decrypts the token with its private key and sends it back.
struct DecryptingServer;

impl Respond for DecryptingServer {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let server_key = crypto::parse_private_key(SERVER_PRIVATE).unwrap();
        let token = body
            .pointer("/gpg_auth/server_verify_token")
            .and_then(Value::as_str)
            .and_then(|token| {
                let allow = crypto::LoginChallenge::Allow;
                block_on(crypto::decrypt_message_with(token, &server_key, "", allow)).ok()
            });
        token.map_or_else(
            || ResponseTemplate::new(400).set_body_json(envelope(&Value::Null)),
            |token| {
                gpgauth("false", "stage0")
                    .insert_header(
                        "X-GPGAuth-Verify-Response",
                        String::from_utf8(token).unwrap(),
                    )
                    .set_body_json(envelope(&Value::Null))
            },
        )
    }
}

/// An answer with the `X-GPGAuth-*` headers of a login step, as Passbolt sends them.
fn gpgauth(authenticated: &str, progress: &str) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("X-GPGAuth-Version", "1.3.0")
        .insert_header("X-GPGAuth-Authenticated", authenticated)
        .insert_header("X-GPGAuth-Progress", progress)
}

pub fn envelope(body: &Value) -> Value {
    json!({"header": {"status": "success", "message": "The operation was successful."}, "body": body})
}

fn ada() -> Value {
    json!({
        "id": ADA_ID,
        "username": "ada@passbolt.test",
        "gpgkey": {"id": "8b6c3a10-0000-4000-8000-000000008888", "armored_key": ADA_PUBLIC}
    })
}

/// PHP `quotemeta(urlencode($armored))`, as the server sends the challenge.
fn php_quotemeta_urlencode(text: &str) -> String {
    url::form_urlencoded::byte_serialize(text.as_bytes())
        .collect::<String>()
        .chars()
        .flat_map(|character| match character {
            '.' | '\\' | '+' | '*' | '?' | '[' | '^' | ']' | '$' | '(' | ')' => {
                vec!['\\', character]
            }
            character => vec![character],
        })
        .collect()
}
