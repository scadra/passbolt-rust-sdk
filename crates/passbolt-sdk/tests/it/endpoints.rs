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
// @since         0.2.0

//! Requests to endpoints the SDK does not model: `request`, `request_raw`, `request_paginated`.

use passbolt_sdk::{
    ApiError, AuthError, PaginationParams, PassboltError, RequestBody, RequestMethod,
};
use rstest::rstest;
use serde_json::{json, Value};

use crate::common::*;

const ENDPOINT: &str = "/desktop/things.json";

#[tokio::test]
async fn a_post_to_an_endpoint_the_sdk_does_not_model_sends_the_csrf_token() {
    let fake = FakePassbolt::new();
    fake.on("POST", ENDPOINT, json!({"id": "t1", "saved": true}));
    let client = login_ada(&fake).await;

    let answer: Value = client
        .request(
            RequestMethod::Post,
            ENDPOINT,
            Some(&json!({"name": "thing"})),
        )
        .await
        .unwrap();

    assert_eq!(answer, json!({"id": "t1", "saved": true}));
    let requests = fake.requests_to("POST", ENDPOINT);
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].header("X-CSRF-Token"), Some(CSRF_TOKEN));
    assert_eq!(requests[0].body, Some(json!({"name": "thing"})));
}

#[rstest]
#[case::get(RequestMethod::Get, "GET")]
#[case::put(RequestMethod::Put, "PUT")]
#[case::delete(RequestMethod::Delete, "DELETE")]
#[tokio::test]
async fn every_method_reaches_the_endpoint(
    #[case] method: RequestMethod,
    #[case] name: &'static str,
) {
    let fake = FakePassbolt::new();
    fake.on(name, ENDPOINT, json!({"ok": name}));
    let client = login_ada(&fake).await;

    let answer: Value = client.request(method, ENDPOINT, None).await.unwrap();

    assert_eq!(answer, json!({"ok": name}));
    assert_eq!(fake.requests_to(name, ENDPOINT).len(), 1);
}

#[tokio::test]
async fn an_mfa_challenge_gives_the_error_of_the_sdk_calls() {
    let fake = FakePassbolt::new();
    fake.on("POST", ENDPOINT, json!({}));
    let client = login_ada(&fake).await;
    fake.require_mfa("123456");

    let error = client
        .request::<Value>(RequestMethod::Post, ENDPOINT, Some(&json!({})))
        .await
        .unwrap_err();

    assert!(
        matches!(error, PassboltError::Auth(AuthError::MfaRequired)),
        "{error:?}"
    );
}

#[tokio::test]
async fn an_error_of_the_server_is_an_api_error_with_its_message() {
    let fake = FakePassbolt::new();
    fake.on_error_saying("PUT", ENDPOINT, 400, "Could not validate the thing.");
    let client = login_ada(&fake).await;

    let error = client
        .request::<Value>(RequestMethod::Put, ENDPOINT, Some(&json!({})))
        .await
        .unwrap_err();

    assert!(
        matches!(&error, PassboltError::Api(ApiError { status: 400, message, .. }) if message == "Could not validate the thing."),
        "{error:?}"
    );
}

#[rstest]
#[case::absolute_url("https://evil.example.com/things.json")]
#[case::another_host("@evil.example.com/things.json")]
#[case::scheme_relative("//evil.example.com/things.json")]
#[tokio::test]
async fn a_path_that_leaves_the_server_is_refused_before_anything_is_sent(#[case] path: &str) {
    let fake = FakePassbolt::new();
    let client = login_ada(&fake).await;
    let requests_after_login = fake.request_count();

    let error = client
        .request::<Value>(RequestMethod::Post, path, Some(&json!({})))
        .await
        .unwrap_err();

    assert!(
        matches!(error, PassboltError::InvalidArgument(_)),
        "{error:?}"
    );
    assert_eq!(fake.request_count(), requests_after_login);
}

#[tokio::test]
async fn a_raw_request_sends_bytes_of_their_type_and_returns_the_answer_as_is() {
    let fake = FakePassbolt::new();
    fake.on("POST", "/desktop/import.json", json!({"imported": 2}));
    let client = login_ada(&fake).await;

    let response = client
        .request_raw(
            RequestMethod::Post,
            "/desktop/import.json",
            Some(RequestBody::Bytes {
                content_type: "text/csv",
                data: b"name,password\nrouter,secret\n",
            }),
        )
        .await
        .unwrap();

    assert_eq!(response.status, 200);
    let answer: Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(answer["body"], json!({"imported": 2}));
    let request = &fake.requests_to("POST", "/desktop/import.json")[0];
    assert_eq!(request.header("Content-Type"), Some("text/csv"));
    assert_eq!(request.header("X-CSRF-Token"), Some(CSRF_TOKEN));
    assert_eq!(
        request.body,
        Some(Value::String("name,password\nrouter,secret\n".into()))
    );
}

#[tokio::test]
async fn a_raw_request_returns_an_error_answer_without_failing() {
    let fake = FakePassbolt::new();
    fake.on_error_saying("GET", ENDPOINT, 404, "Not found.");
    let client = login_ada(&fake).await;

    let response = client
        .request_raw(RequestMethod::Get, ENDPOINT, None)
        .await
        .unwrap();

    assert_eq!(response.status, 404);
}

#[tokio::test]
async fn a_get_with_a_body_is_refused() {
    let fake = FakePassbolt::new();
    let client = login_ada(&fake).await;

    let error = client
        .request_raw(
            RequestMethod::Get,
            ENDPOINT,
            Some(RequestBody::Json(&json!({}))),
        )
        .await
        .err()
        .expect("a GET with a body is sent");

    assert!(
        matches!(error, PassboltError::InvalidArgument(_)),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_list_is_read_page_after_page() {
    let fake = FakePassbolt::new();
    fake.on_pages(
        "/desktop/list.json",
        3,
        2,
        vec![json!([{"id": 1}, {"id": 2}]), json!([{"id": 3}])],
    );
    let client = login_ada(&fake).await;

    let items: Vec<Value> = client
        .request_paginated(
            "/desktop/list.json",
            &[],
            &PaginationParams {
                page: None,
                limit: Some(2),
            },
        )
        .await
        .unwrap();

    assert_eq!(
        items,
        vec![json!({"id": 1}), json!({"id": 2}), json!({"id": 3})]
    );
}
