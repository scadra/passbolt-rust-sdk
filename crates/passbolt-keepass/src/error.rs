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

//! Why a KDBX file could not be read or written: a message for the user, its causes appended.

use std::fmt;

/// Why a KDBX file could not be read or written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeepassError(String);

impl KeepassError {
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    /// The message, without its causes' types.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KeepassError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for KeepassError {}

macro_rules! from_error {
    ($($error:ty),*) => {
        $(impl From<$error> for KeepassError {
            fn from(error: $error) -> Self {
                Self(error.to_string())
            }
        })*
    };
}

from_error!(
    std::io::Error,
    std::num::TryFromIntError,
    std::array::TryFromSliceError
);

pub type Result<T, E = KeepassError> = std::result::Result<T, E>;

/// `context` and `with_context` on results and options, as the code had them with `anyhow`:
/// the message, then its cause.
pub(crate) trait Context<T> {
    fn context(self, message: impl fmt::Display) -> Result<T>;

    fn with_context<M: fmt::Display>(self, message: impl FnOnce() -> M) -> Result<T>;
}

impl<T, E: fmt::Display> Context<T> for std::result::Result<T, E> {
    fn context(self, message: impl fmt::Display) -> Result<T> {
        self.map_err(|error| KeepassError(format!("{message}: {error}")))
    }

    fn with_context<M: fmt::Display>(self, message: impl FnOnce() -> M) -> Result<T> {
        self.map_err(|error| KeepassError(format!("{}: {error}", message())))
    }
}

impl<T> Context<T> for Option<T> {
    fn context(self, message: impl fmt::Display) -> Result<T> {
        self.ok_or_else(|| KeepassError(message.to_string()))
    }

    fn with_context<M: fmt::Display>(self, message: impl FnOnce() -> M) -> Result<T> {
        self.ok_or_else(|| KeepassError(message().to_string()))
    }
}

/// Return early with a [`KeepassError`] of the formatted message.
macro_rules! bail {
    ($format:literal $($arguments:tt)*) => {
        return Err($crate::error::KeepassError::new(format!($format $($arguments)*)))
    };
    ($message:expr) => {
        return Err($crate::error::KeepassError::new($message))
    };
}

/// Return early with a [`KeepassError`] of the formatted message unless `condition` holds.
macro_rules! ensure {
    ($condition:expr, $($message:tt)*) => {
        if !$condition {
            $crate::error::bail!($($message)*);
        }
    };
}

pub(crate) use {bail, ensure};
