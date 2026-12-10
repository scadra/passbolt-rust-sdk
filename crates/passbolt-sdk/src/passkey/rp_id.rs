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

//! Relying party ids: which origin may use which passkey, as WebAuthn and the browser
//! extension decide it.

use std::sync::OnceLock;

use url::{Host, Url};

use crate::error::PasskeyError;

/// A lowercase domain name: labels of 1 to 63 characters from `a-z`, `0-9`, `-` and `_`, no hyphen
/// at either end, `_` except in the last label, which starts with a letter (no IP address).
/// The pattern of the `v5-passkey` resource type.
const RP_ID_PATTERN: &str =
    "^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\\.)*[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$";
const RP_ID_MAX_LENGTH: usize = 253;

/// The hosts where plain http is a secure context, as browsers treat them.
const LOOPBACK_HOSTS: [&str; 2] = ["localhost", "127.0.0.1"];

/// Whether `rp_id` is a domain name a passkey resource can store.
#[must_use]
pub fn is_valid_rp_id(rp_id: &str) -> bool {
    static PATTERN: OnceLock<Option<regex_lite::Regex>> = OnceLock::new();
    rp_id.len() <= RP_ID_MAX_LENGTH
        && PATTERN
            .get_or_init(|| regex_lite::Regex::new(RP_ID_PATTERN).ok())
            .as_ref()
            .is_some_and(|pattern| pattern.is_match(rp_id))
}

/// Whether a passkey of `rp_id` signs in to the site of `uri`: its host is the relying party or a
/// subdomain of it. A URI without a scheme is read as https.
#[must_use]
pub fn is_rp_id_of_uri(rp_id: &str, uri: &str) -> bool {
    let uri = if uri.contains("://") {
        uri.to_string()
    } else {
        format!("https://{uri}")
    };
    let Ok(url) = Url::parse(&uri) else {
        return false;
    };
    url.host_str().is_some_and(|host| {
        host == rp_id
            || host
                .strip_suffix(rp_id)
                .is_some_and(|subdomain| subdomain.ends_with('.'))
    })
}

/// The relying party id of a ceremony of the page at `origin` (WebAuthn 5.1.3 step 8).
///
/// The origin host, or `requested_rp_id` when it is the host or a registrable domain suffix of
/// it, the private section of the Public Suffix List included.
///
/// `origin` is the serialized origin of the page, `https://login.example.com`; plain http only
/// on `localhost`.
///
/// # Errors
///
/// [`PasskeyError::Unsupported`] for an origin that is not secure or whose host is an IP address,
/// or an id the origin may not use or a passkey resource cannot store.
pub fn determine(origin: &str, requested_rp_id: Option<&str>) -> Result<String, PasskeyError> {
    let unsupported = |reason: &str| PasskeyError::Unsupported(reason.into());
    let url = Url::parse(origin).map_err(|_| unsupported("the origin is not a URL"))?;
    if url.origin().ascii_serialization() != origin {
        return Err(unsupported(
            "the origin is a scheme and a host, without path: https://example.com",
        ));
    }
    let host = match url.host() {
        Some(Host::Domain(host)) => host,
        Some(Host::Ipv4(_) | Host::Ipv6(_)) => {
            return Err(unsupported("the origin host is an IP address"))
        }
        None => return Err(unsupported("the origin has no host")),
    };
    let secure =
        url.scheme() == "https" || (url.scheme() == "http" && LOOPBACK_HOSTS.contains(&host));
    if !secure {
        return Err(unsupported("the origin is not secure: https only"));
    }
    if host.ends_with('.') {
        return Err(unsupported("the origin host ends with a dot"));
    }
    let rp_id = requested_rp_id.unwrap_or(host);
    if rp_id != host && !is_registrable_suffix(host, rp_id) {
        return Err(unsupported(
            "the relying party id is not a registrable domain suffix of the origin host",
        ));
    }
    if !is_valid_rp_id(rp_id) {
        return Err(unsupported(
            "the relying party id is not a domain name a passkey can be kept for",
        ));
    }
    Ok(rp_id.to_string())
}

/// Whether `rp_id` is a parent domain of `host` that is neither a public suffix nor inside the
/// public suffix of `host`.
fn is_registrable_suffix(host: &str, rp_id: &str) -> bool {
    let is_parent = host
        .strip_suffix(rp_id)
        .is_some_and(|subdomain| subdomain.ends_with('.'));
    let rp_id_is_public_suffix = psl::suffix_str(rp_id).is_none_or(|suffix| suffix == rp_id);
    let host_suffix = psl::suffix_str(host).unwrap_or_default();
    let inside_host_suffix = format!(".{host_suffix}").ends_with(&format!(".{rp_id}"));
    is_parent && !rp_id_is_public_suffix && !inside_host_suffix
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    // The cases of the browser extension's rpIdUtils.test.js.
    #[rstest]
    #[case::host("https://www.example.com", None, "www.example.com")]
    #[case::the_host_asked_for(
        "https://www.example.com",
        Some("www.example.com"),
        "www.example.com"
    )]
    #[case::registrable_suffix(
        "https://login.www.example.co.uk",
        Some("example.co.uk"),
        "example.co.uk"
    )]
    #[case::under_a_private_suffix("https://foo.github.io", Some("foo.github.io"), "foo.github.io")]
    #[case::localhost("http://localhost:3000", None, "localhost")]
    #[case::underscore_in_a_subdomain("https://my_app.example.com", None, "my_app.example.com")]
    #[case::parent_domain("https://login.example.com", Some("example.com"), "example.com")]
    fn test_determine_accepts(
        #[case] origin: &str,
        #[case] requested: Option<&str>,
        #[case] expected: &str,
    ) {
        assert_eq!(determine(origin, requested).unwrap(), expected);
    }

    #[rstest]
    #[case::ipv4("https://127.0.0.1", None)]
    #[case::ipv6("https://[::1]", None)]
    #[case::public_suffix("https://www.example.co.uk", Some("co.uk"))]
    #[case::private_public_suffix("https://foo.github.io", Some("github.io"))]
    #[case::inside_the_host_suffix(
        "https://example.compute.amazonaws.com",
        Some("compute.amazonaws.com")
    )]
    #[case::top_level_domain("https://example.com", Some("com"))]
    #[case::other_domain("https://www.example.com", Some("example.org"))]
    #[case::not_a_whole_label("https://www.example.com", Some("ample.com"))]
    #[case::subdomain_of_the_host("https://example.com", Some("www.example.com"))]
    #[case::upper_case("https://www.example.com", Some("Example.com"))]
    #[case::trailing_dot_id("https://www.example.com", Some("example.com."))]
    #[case::empty_id("https://www.example.com", Some(""))]
    #[case::trailing_dot_host("https://www.example.com.", None)]
    #[case::suffix_on_a_trailing_dot_host("https://evil.com.", Some("com."))]
    #[case::hyphen_edged_label("https://-login.example.com", None)]
    #[case::label_over_63_characters(&format!("https://{}.example.com", "a".repeat(64)), None)]
    #[case::plain_http("http://example.com", None)]
    #[case::path("https://example.com/login", None)]
    #[case::not_a_url("example.com", None)]
    fn test_determine_refuses(#[case] origin: &str, #[case] requested: Option<&str>) {
        assert!(
            matches!(
                determine(origin, requested),
                Err(PasskeyError::Unsupported(_))
            ),
            "{origin} {requested:?}"
        );
    }

    #[rstest]
    #[case::subdomain("https://login.example.com/path", true)]
    #[case::port("https://example.com:8443", true)]
    #[case::without_scheme("example.com", true)]
    #[case::upper_case_host("https://EXAMPLE.com", true)]
    #[case::other_domain_ending_alike("https://example.com.attacker.com", false)]
    #[case::hyphenated_lookalike("https://attacker-example.com", false)]
    #[case::ip_address("https://127.0.0.1", false)]
    fn test_is_rp_id_of_uri(#[case] uri: &str, #[case] expected: bool) {
        assert_eq!(is_rp_id_of_uri("example.com", uri), expected);
    }

    #[test]
    fn test_a_parent_domain_is_not_the_site_of_a_subdomain_passkey() {
        assert!(!is_rp_id_of_uri("login.example.com", "https://example.com"));
    }
}
