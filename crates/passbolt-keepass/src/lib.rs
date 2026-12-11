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

//! `KeePass` import and export of Passbolt resources, as the browser extension makes them, for
//! the CLI and the desktop application.
//!
//! - [`kdbx::read`] opens a KDBX 3.1 or 4 file (a password, a key file, both or neither), and
//!   [`import::read`] turns its entries and groups into the external resources and folders the
//!   SDK imports (`passbolt_sdk::exchange`).
//! - [`export::export`] writes decrypted resource views and their folders as a KDBX 3.1 or 4
//!   database, to any writer.

pub mod error;
pub mod export;
pub mod import;
pub mod kdbx;
pub mod kdbx3;

pub use error::KeepassError;
