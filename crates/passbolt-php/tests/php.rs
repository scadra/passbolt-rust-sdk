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

//! The PHP package itself against a wiremock Passbolt: `packaging/php/tests/session.php`, run
//! by the PHP of `PASSBOLT_PHP` (a `php` with the FFI extension), with the options of
//! `PASSBOLT_PHP_ARGS`. Skipped without `PASSBOLT_PHP`.

mod common;

use std::process::Command;

use futures_executor::block_on;
use passbolt_sdk::crypto;
use serde_json::{json, Value};

use common::{Passbolt, ADA_ID, ADA_PUBLIC};

const RESOURCE_ID: &str = "7a5b2c30-0000-4000-8000-0000000000e1";
const MISSING_FOLDER_ID: &str = "5f6e7d8c-0000-4000-8000-0000000000f9";
const PASSWORD_AND_DESCRIPTION_ID: &str = "a28a04cd-6f53-518a-967c-9963bf9cec51";

/// A v4 resource whose secret is encrypted for ada.
fn resource() -> Value {
    let ada_key = crypto::parse_public_key(ADA_PUBLIC).unwrap();
    let secret = r#"{"password":"s3cr3t","description":"prod"}"#;
    json!({
        "id": RESOURCE_ID,
        "name": "GitHub",
        "username": "ada",
        "resource_type_id": PASSWORD_AND_DESCRIPTION_ID,
        "created": "2025-09-16T10:00:00+00:00",
        "modified": "2025-09-16T10:00:00+00:00",
        "secrets": [{"user_id": ADA_ID, "data": block_on(crypto::encrypt_message(secret.as_bytes(), &[&ada_key])).unwrap()}]
    })
}

#[test]
fn test_the_php_package_runs_a_session() {
    let Ok(php) = std::env::var("PASSBOLT_PHP") else {
        eprintln!("skipped: PASSBOLT_PHP gives no php");
        return;
    };
    let passbolt = Passbolt::new();
    passbolt.on(
        "GET",
        &format!("/resources/{RESOURCE_ID}.json"),
        &resource(),
    );
    passbolt.on("GET", "/resources.json", &json!([resource()]));
    passbolt.on(
        "GET",
        "/resource-types.json",
        &json!([{"id": PASSWORD_AND_DESCRIPTION_ID, "slug": "password-and-description", "name": "Password and description"}]),
    );
    passbolt.on("GET", "/folders.json", &json!([]));
    passbolt.on_status(
        "GET",
        &format!("/folders/{MISSING_FOLDER_ID}.json"),
        404,
        &Value::Null,
    );
    passbolt.on("GET", "/auth/logout.json", &Value::Null);
    passbolt.on("POST", "/auth/logout.json", &Value::Null);
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let library = std::env::var("PASSBOLT_PHP_LIBRARY").unwrap_or_else(|_| {
        let (prefix, suffix) = (std::env::consts::DLL_PREFIX, std::env::consts::DLL_SUFFIX);
        format!("{root}/target/debug/{prefix}passbolt_php{suffix}")
    });
    let php_args = std::env::var("PASSBOLT_PHP_ARGS").unwrap_or_default();

    let output = Command::new(php)
        .args(php_args.split_whitespace())
        .arg(format!("{root}/packaging/php/tests/session.php"))
        .env("PASSBOLT_PHP_LIBRARY", library)
        .env("PASSBOLT_URL", passbolt.uri())
        .env(
            "PASSBOLT_KEYS",
            format!("{root}/crates/passbolt-sdk/tests/fixtures/keys"),
        )
        .env("PASSBOLT_USER_ID", ADA_ID)
        .env("PASSBOLT_RESOURCE_ID", RESOURCE_ID)
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}{stderr}");
    assert!(stdout.contains("ok: logout"), "{stdout}");
}
