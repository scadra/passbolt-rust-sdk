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

//! The native library of the PHP package (`packaging/php`), called through PHP's FFI.
//!
//! One C function runs one operation: [`passbolt_php_call`] reads a JSON request,
//! `{"op": "...", "session": <number>, "args": {...}}` (`session` for the operations of a
//! session, the number `login` gives), and gives a JSON response, `{"ok": <value>}` or
//! `{"error": {"code": "...", "message": "...", "status": <HTTP status>}}`. The error codes are
//! those of the JavaScript package. [`passbolt_php_free`] frees the response.
//!
//! ```c
//! char *passbolt_php_call(const char *input, size_t length, size_t *output_length);
//! void passbolt_php_free(char *output, size_t length);
//! ```

// Each operation owns the arguments read for it from JSON.
#![allow(clippy::needless_pass_by_value)]

mod error;
mod operation;
mod runtime;
mod session;

use serde::Deserialize;
use serde_json::Value;
use zeroize::Zeroize;

pub use error::Failure;

/// A request of the PHP package.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    op: String,
    #[serde(default)]
    session: Option<u64>,
    #[serde(default)]
    args: Value,
}

/// The JSON response to the JSON request `input`.
#[must_use]
pub fn call(input: &[u8]) -> Vec<u8> {
    let response = match serde_json::from_slice::<Request>(input) {
        Ok(request) => operation::run(&request.op, request.session, request.args),
        Err(error) => Err(Failure::invalid_argument(format!(
            "Invalid request: {error}"
        ))),
    };
    let response = match response {
        Ok(value) => serde_json::json!({ "ok": value }),
        Err(failure) => serde_json::json!({ "error": failure }),
    };
    serde_json::to_vec(&response).unwrap_or_else(|_| {
        br#"{"error":{"code":"UNKNOWN","message":"the response is not JSON"}}"#.to_vec()
    })
}

/// Run the JSON request of `length` bytes at `input`; the JSON response, of `*output_length`
/// bytes, to give back to [`passbolt_php_free`].
///
/// # Safety
///
/// `input` points to `length` readable bytes, and `output_length` to a writable `size_t`.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn passbolt_php_call(
    input: *const u8,
    length: usize,
    output_length: *mut usize,
) -> *mut u8 {
    // SAFETY: the caller gives `length` readable bytes at `input`.
    let input = unsafe { std::slice::from_raw_parts(input, length) };
    let output = call(input).into_boxed_slice();
    // SAFETY: the caller gives a writable `size_t` at `output_length`.
    unsafe { *output_length = output.len() };
    Box::into_raw(output).cast()
}

/// Free a response of [`passbolt_php_call`], overwritten first: it may hold secrets.
///
/// # Safety
///
/// `output` and `length` are those of one response of [`passbolt_php_call`], freed once.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn passbolt_php_free(output: *mut u8, length: usize) {
    if output.is_null() {
        return;
    }
    // SAFETY: `output` is the box of `length` bytes `passbolt_php_call` gave away.
    let mut output = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(output, length)) };
    output.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(input: &str) -> Value {
        serde_json::from_slice(&call(input.as_bytes())).unwrap()
    }

    #[test]
    fn test_an_operation_answers_ok() {
        let response = response(r#"{"op": "openpgpEngine"}"#);

        assert!(response["ok"].is_string(), "{response}");
    }

    #[test]
    fn test_a_request_that_is_not_json_is_an_invalid_argument() {
        let response = response("not json");

        assert_eq!(response["error"]["code"], "INVALID_ARGUMENT");
    }

    #[test]
    fn test_an_unknown_operation_is_an_invalid_argument() {
        let response = response(r#"{"op": "fly"}"#);

        assert_eq!(response["error"]["code"], "INVALID_ARGUMENT");
        assert!(response["error"]["message"]
            .as_str()
            .unwrap()
            .contains("fly"));
    }

    #[test]
    fn test_the_c_functions_give_and_free_a_response() {
        let input = br#"{"op": "openpgpEngine"}"#;
        let mut length = 0;

        #[allow(unsafe_code)]
        // SAFETY: a valid input and length; the output is freed once.
        let text = unsafe {
            let output = passbolt_php_call(input.as_ptr(), input.len(), &raw mut length);
            let text = String::from_utf8(std::slice::from_raw_parts(output, length).to_vec());
            passbolt_php_free(output, length);
            text
        };

        assert!(text.unwrap().starts_with(r#"{"ok":"#));
    }
}
