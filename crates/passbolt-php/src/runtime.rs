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

//! The runtime the operations run on: the PHP call blocks until it ends.

use std::future::Future;
use std::sync::LazyLock;

use crate::Failure;

static RUNTIME: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("the tokio runtime of the PHP library starts")
});

/// Wait for `operation` on the runtime.
pub fn block_on<T, E: Into<Failure>>(
    operation: impl Future<Output = Result<T, E>>,
) -> Result<T, Failure> {
    RUNTIME.block_on(operation).map_err(Into::into)
}
