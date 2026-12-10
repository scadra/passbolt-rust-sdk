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

//! Threads for the `OpenPGP` operations that take milliseconds (RSA, S2K), off the threads of
//! the caller's executor.
//!
//! Without a runtime of its own: the SDK runs under tokio, under `futures-executor`, behind
//! `block_on` in the bindings. One thread per CPU, started on the first operation; a job runs
//! inline when no thread could be started.

use std::future::Future;
use std::num::NonZero;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::pin::Pin;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll, Waker};

use super::CryptoFuture;
use crate::error::CryptoError;

type Job = Box<dyn FnOnce() + Send>;

/// The queue of the threads, `None` when none could be started.
fn queue() -> Option<&'static Sender<Job>> {
    static QUEUE: OnceLock<Option<Sender<Job>>> = OnceLock::new();
    QUEUE
        .get_or_init(|| {
            let (sender, receiver) = mpsc::channel::<Job>();
            let receiver = Arc::new(Mutex::new(receiver));
            let threads = std::thread::available_parallelism().map_or(4, NonZero::get);
            let started = (0..threads)
                .filter(|index| {
                    let receiver = Arc::clone(&receiver);
                    std::thread::Builder::new()
                        .name(format!("passbolt-openpgp-{index}"))
                        .spawn(move || work(&receiver))
                        .is_ok()
                })
                .count();
            (started > 0).then_some(sender)
        })
        .as_ref()
}

/// Run the jobs of `receiver` until the queue is gone; a job that panics does not end the thread.
fn work(receiver: &Mutex<Receiver<Job>>) {
    loop {
        let job = receiver
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .recv();
        let Ok(job) = job else { return };
        let _ = catch_unwind(AssertUnwindSafe(job));
    }
}

/// `job` on a thread of the pool. `lost` makes the error of a job that ended without a result
/// (it panicked).
pub fn run<T: Send + 'static>(
    lost: fn(String) -> CryptoError,
    job: impl FnOnce() -> Result<T, CryptoError> + Send + 'static,
) -> CryptoFuture<'static, T> {
    let shared = Arc::new(Mutex::new(Shared::default()));
    let reply = Reply {
        shared: Arc::clone(&shared),
    };
    let job: Job = Box::new(move || reply.send(job()));
    match queue() {
        Some(queue) => {
            if let Err(mpsc::SendError(job)) = queue.send(job) {
                job();
            }
        }
        None => job(),
    }
    Box::pin(Pending { shared, lost })
}

struct Shared<T> {
    result: Option<Result<T, CryptoError>>,
    done: bool,
    waker: Option<Waker>,
}

impl<T> Default for Shared<T> {
    fn default() -> Self {
        Self {
            result: None,
            done: false,
            waker: None,
        }
    }
}

/// The side of the job: done once dropped, with or without a result.
struct Reply<T> {
    shared: Arc<Mutex<Shared<T>>>,
}

impl<T> Reply<T> {
    fn send(&self, result: Result<T, CryptoError>) {
        self.shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .result = Some(result);
    }
}

impl<T> Drop for Reply<T> {
    fn drop(&mut self) {
        let waker = {
            let mut shared = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
            shared.done = true;
            shared.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// The side of the caller.
struct Pending<T> {
    shared: Arc<Mutex<Shared<T>>>,
    lost: fn(String) -> CryptoError,
}

impl<T> Future for Pending<T> {
    type Output = Result<T, CryptoError>;

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let mut shared = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        if shared.done {
            return Poll::Ready(
                shared
                    .result
                    .take()
                    .unwrap_or_else(|| Err((self.lost)("the OpenPGP operation panicked".into()))),
            );
        }
        shared.waker = Some(context.waker().clone());
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use futures_executor::block_on;

    use super::*;

    #[test]
    fn test_a_job_runs_off_the_calling_thread() {
        let caller = std::thread::current().id();
        let worker = block_on(run(
            CryptoError::Decrypt,
            || Ok(std::thread::current().id()),
        ));
        assert_ne!(worker.unwrap(), caller);
    }

    #[test]
    fn test_the_error_of_a_job_comes_back() {
        let result: Result<(), _> = block_on(run(CryptoError::Decrypt, || {
            Err(CryptoError::WrongPassphrase("no".into()))
        }));
        assert!(matches!(result, Err(CryptoError::WrongPassphrase(_))));
    }

    #[test]
    fn test_a_job_that_panics_gives_an_error_and_the_pool_goes_on() {
        let result: Result<(), _> = block_on(run(CryptoError::Encrypt, || panic!("boom")));
        assert!(matches!(result, Err(CryptoError::Encrypt(_))));
        assert_eq!(block_on(run(CryptoError::Decrypt, || Ok(1))).unwrap(), 1);
    }

    #[test]
    // Every job is queued before the first one is awaited.
    #[allow(clippy::needless_collect)]
    fn test_more_jobs_than_threads_all_complete() {
        let jobs: Vec<_> = (0..64)
            .map(|index| run(CryptoError::Decrypt, move || Ok(index)))
            .collect();
        let results: Vec<u32> = jobs.into_iter().map(|job| block_on(job).unwrap()).collect();
        assert_eq!(results, (0..64).collect::<Vec<_>>());
    }
}
