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

//! Requests to the endpoints the SDK does not model, with its session: the CSRF token, the MFA
//! challenge answered (or reported) as for its own calls, and the same errors.
//!
//! Use a dedicated function when there is one: it checks what it reads and writes, and decrypts
//! and encrypts what must be. These requests send and return the data as it is.

use serde::de::DeserializeOwned;
use serde_json::Value;
use url::Url;

use super::{Method, PassboltSdk};
use crate::error::PassboltError;
use crate::http::{HttpClient, HttpResponse};
use crate::types::PaginationParams;

/// The method of a request to an endpoint the SDK does not model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestMethod {
    Get,
    Post,
    Put,
    Delete,
}

impl From<RequestMethod> for Method {
    fn from(method: RequestMethod) -> Self {
        match method {
            RequestMethod::Get => Self::Get,
            RequestMethod::Post => Self::Post,
            RequestMethod::Put => Self::Put,
            RequestMethod::Delete => Self::Delete,
        }
    }
}

/// The body of a request: JSON, or bytes of another type, such as a file or a multipart form
/// (`multipart/form-data; boundary=...`, the form written by the caller).
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum RequestBody<'a> {
    Json(&'a Value),
    Bytes {
        content_type: &'a str,
        data: &'a [u8],
    },
}

impl<H: HttpClient> PassboltSdk<H> {
    /// Send `method` to `path`, a path of the server (`/rbacs/me.json`, with its query if any),
    /// with a JSON `body`; the `body` of the answer, read as `T` (a [`Value`] to take it as it is).
    ///
    /// An answer of 400 or more is an [`ApiError`](crate::ApiError), with the message of the
    /// server; an MFA challenge is answered with the MFA provider of the session, else reported.
    /// A `path` that is not a path of the server (an absolute URL, another host, out of the path
    /// of the server) is refused before anything is sent.
    pub async fn request<T: DeserializeOwned>(
        &self,
        method: RequestMethod,
        path: &str,
        body: Option<&Value>,
    ) -> Result<T, PassboltError> {
        let response = self
            .request_raw(method, path, body.map(RequestBody::Json))
            .await?;
        self.parse_response(&response)
    }

    /// Send `method` to `path` with `body`; the answer as the server sent it, whatever its
    /// status, for a download or an answer that is not JSON.
    ///
    /// The MFA challenge and the refused paths are those of [`request`](Self::request). A GET
    /// has no body.
    pub async fn request_raw(
        &self,
        method: RequestMethod,
        path: &str,
        body: Option<RequestBody<'_>>,
    ) -> Result<HttpResponse, PassboltError> {
        let url = self.endpoint_url(path)?;
        let json;
        let (data, content_type): (Option<&[u8]>, Option<&str>) = match body {
            None => (None, None),
            Some(RequestBody::Json(value)) => {
                json = serde_json::to_vec(value)?;
                (Some(&json), None)
            }
            Some(RequestBody::Bytes { content_type, data }) => (Some(data), Some(content_type)),
        };
        if method == RequestMethod::Get && data.is_some() {
            return Err(PassboltError::InvalidArgument(format!(
                "GET {path}: a GET request has no body"
            )));
        }
        let headers: Vec<(&str, &str)> = content_type
            .map(|content_type| ("Content-Type", content_type))
            .into_iter()
            .collect();
        self.send_with_headers(method.into(), url.as_str(), data, &headers)
            .await
    }

    /// GET the list at `path` with `query`: one page when `pagination` names it, else every page,
    /// as the SDK reads its own lists.
    pub async fn request_paginated<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
        pagination: &PaginationParams,
    ) -> Result<Vec<T>, PassboltError> {
        self.endpoint_url(path)?;
        self.get_paginated(path, query, pagination).await
    }

    fn endpoint_url(&self, path: &str) -> Result<Url, PassboltError> {
        endpoint_url(&self.base_url, path)
    }
}

/// The URL of `path` on the server of `base_url`; refused unless it stays on the server, under
/// its path.
fn endpoint_url(base_url: &str, path: &str) -> Result<Url, PassboltError> {
    let refused = |why: &str| PassboltError::InvalidArgument(format!("request to {path:?}: {why}"));
    if !path.starts_with('/') || path.starts_with("//") {
        return Err(refused(
            "not a path of the server: it must start with a single /",
        ));
    }
    if path.contains('\\') || path.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(refused(
            "a path holds no backslash, space nor control character",
        ));
    }
    let base = Url::parse(base_url)
        .map_err(|error| PassboltError::Config(format!("server URL: {error}")))?;
    let url =
        Url::parse(&format!("{base_url}{path}")).map_err(|error| refused(&error.to_string()))?;
    let base_path = base.path().trim_end_matches('/');
    let under_base = url.path() == base_path
        || url
            .path()
            .strip_prefix(base_path)
            .is_some_and(|rest| rest.starts_with('/'));
    if url.origin() != base.origin()
        || !url.username().is_empty()
        || url.password().is_some()
        || !under_base
    {
        return Err(refused("it leaves the server"));
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::root("https://passbolt.example.com", "/rbacs/me.json")]
    #[case::query("https://passbolt.example.com", "/roles.json?api-version=v2")]
    #[case::sub_path("https://example.com/passbolt", "/users/me.json")]
    fn test_a_path_of_the_server_is_kept(#[case] base: &str, #[case] path: &str) {
        let url = endpoint_url(base, path).unwrap();
        assert_eq!(url.as_str(), format!("{base}{path}"));
    }

    #[rstest]
    #[case::absolute_url("https://passbolt.example.com", "https://evil.example.com/x")]
    #[case::user_info("https://passbolt.example.com", "@evil.example.com/x")]
    #[case::scheme_relative("https://passbolt.example.com", "//evil.example.com/x")]
    #[case::backslash("https://passbolt.example.com", "/\\evil.example.com/x")]
    #[case::newline("https://passbolt.example.com", "/x\n@evil.example.com")]
    #[case::out_of_the_sub_path("https://example.com/passbolt", "/../admin.json")]
    #[case::encoded_dots("https://example.com/passbolt", "/%2e%2e/admin.json")]
    fn test_a_path_that_leaves_the_server_is_refused(#[case] base: &str, #[case] path: &str) {
        assert!(
            matches!(
                endpoint_url(base, path),
                Err(PassboltError::InvalidArgument(_))
            ),
            "{path}"
        );
    }
}
