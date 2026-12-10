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

//! Decrypted secrets wiped from memory when dropped: the protected variants of the reads.

use secrecy::ExposeSecret;

use crate::common::*;

#[tokio::test]
async fn a_json_secret_is_read_protected_as_the_plain_read_gives_it() {
    let client = login_ada(&FakePassbolt::new()).await;
    let resource = data::resource(
        "password-and-description",
        r#"{"password":"s3cr3t","description":"prod"}"#,
    );

    let protected = client
        .decrypt_resource_secret_protected(&resource)
        .await
        .unwrap()
        .unwrap();
    let plain = client.decrypt_resource_secret(&resource).await.unwrap();

    assert_eq!(
        protected.password.as_ref().map(ExposeSecret::expose_secret),
        plain.password.as_deref()
    );
    assert_eq!(
        protected
            .description
            .as_ref()
            .map(ExposeSecret::expose_secret),
        plain.description.as_deref()
    );
}

#[tokio::test]
async fn the_text_of_a_secret_is_read_protected_as_written() {
    let client = login_ada(&FakePassbolt::new()).await;
    let resource = data::resource("password-string", "just-a-password");

    let text = client
        .decrypt_resource_secret_text_protected(&resource)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(text.expose_secret(), "just-a-password");
}
