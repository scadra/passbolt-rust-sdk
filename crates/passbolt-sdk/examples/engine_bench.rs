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

//! The time of each `OpenPGP` operation of the SDK, on every engine built in.
//!
//! ```bash
//! cargo run --release -p passbolt-sdk --example engine_bench --features gopenpgp,sequoia,pqc
//! ```
//!
//! `BENCH_ITERATIONS` (default 50) sets the runs per operation, after one warm-up run. Prints a
//! Markdown table of the median and the 95th percentile, in milliseconds, as
//! `docs/security/benchmark.md` shows them.
//!
//! A second table gives the size of each key and message, in bytes, as armored text.
//!
//! With the `pqc` feature, rPGP runs in the post-quantum mode too (`rpgp-pqc`). The
//! post-quantum users, frank and grace, are skipped by the engines that cannot read their keys.
//!
//! A third table times the decryption of batches of v5 metadata, once per batch: the sizes of
//! `BENCH_BATCHES` (default `1000,10000`, empty to skip it).

use std::error::Error;
use std::future::Future;
use std::pin::Pin;
use std::task::Poll;
use std::time::{Duration, Instant};

use futures_executor::block_on;
use passbolt_sdk::crypto::{self, OpenPgp, PrivateKey, PublicKey, SessionKey, Signer};
use passbolt_sdk::error::CryptoError;

const KEYS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/keys/");
/// The size of a typical secret: a password and its description, as JSON.
const SECRET: &str =
    r#"{"password":"correct horse battery staple","description":"The router of the office"}"#;
/// The size of typical v5 resource metadata.
const METADATA: &str = r#"{"object_type":"PASSBOLT_RESOURCE_METADATA","resource_type_id":"a28a04cd-6f53-518a-967c-9963bf9cec51","name":"Office router","username":"admin","uris":["https://router.office.example.com"],"description":"The router of the office","icon":null,"custom_fields":[]}"#;
/// The users a secret is shared with in the sharing case.
const SHARED_WITH: [&str; 5] = ["ada", "betty", "carol", "erin", "server"];

type BenchResult<T> = Result<T, Box<dyn Error>>;

/// A user of `tests/fixtures/keys`, and the algorithms of its key.
struct User {
    name: &'static str,
    passphrase: &'static str,
    algorithms: &'static str,
}

const USERS: [User; 4] = [
    User {
        name: "ada",
        passphrase: "ada-passphrase",
        algorithms: "RSA-2048",
    },
    User {
        name: "erin",
        passphrase: "erin-passphrase",
        algorithms: "Ed25519/X25519",
    },
    User {
        name: "frank",
        passphrase: "frank-passphrase",
        algorithms: "v4 Ed25519, X25519 + ML-KEM-768",
    },
    User {
        name: "grace",
        passphrase: "grace-passphrase",
        algorithms: "v6 ML-DSA-65, ML-KEM-768",
    },
];

struct Timing {
    median: Duration,
    percentile_95: Duration,
}

fn armored_key(file: &str) -> BenchResult<String> {
    Ok(std::fs::read_to_string(format!("{KEYS}{file}"))?)
}

/// Run `operation` once to warm up, then `iterations` times.
fn measure(
    iterations: usize,
    mut operation: impl FnMut() -> BenchResult<()>,
) -> BenchResult<Timing> {
    operation()?;
    let mut durations = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let start = Instant::now();
        operation()?;
        durations.push(start.elapsed());
    }
    durations.sort_unstable();
    let last = durations.len().saturating_sub(1);
    Ok(Timing {
        median: durations[last / 2],
        percentile_95: durations[last * 95 / 100],
    })
}

fn milliseconds(duration: Duration) -> String {
    format!("{:.3}", duration.as_secs_f64() * 1000.0)
}

fn print_row(engine: &str, operation: &str, timing: &Timing) {
    println!(
        "| {engine} | {operation} | {} | {} |",
        milliseconds(timing.median),
        milliseconds(timing.percentile_95)
    );
}

/// The armored size of the keys of `user`, and of a secret for them, plain and signed; `None`
/// when `openpgp` cannot read their keys, an error when it cannot use them.
fn sizes(openpgp: &OpenPgp, user: &User) -> BenchResult<Option<[usize; 4]>> {
    let private_armored = armored_key(&format!("{}_private.asc", user.name))?;
    let public_armored = armored_key(&format!("{}_public.asc", user.name))?;
    let (Ok(private), Ok(public)) = (
        openpgp.parse_private_key(&private_armored),
        openpgp.parse_public_key(&public_armored),
    ) else {
        return Ok(None);
    };
    let signer = Signer {
        key: &private,
        passphrase: user.passphrase,
    };
    let message = block_on(crypto::encrypt_message(SECRET.as_bytes(), &[&public]))?;
    let signed = block_on(crypto::sign_and_encrypt(SECRET, &[signer], &[&public]))?;
    Ok(Some([
        public_armored.len(),
        private_armored.len(),
        message.len(),
        signed.len(),
    ]))
}

fn bench_user(openpgp: &OpenPgp, user: &User, iterations: usize) -> BenchResult<()> {
    let private_armored = armored_key(&format!("{}_private.asc", user.name))?;
    let public_armored = armored_key(&format!("{}_public.asc", user.name))?;
    let (private, public): (PrivateKey, PublicKey) = match (
        openpgp.parse_private_key(&private_armored),
        openpgp.parse_public_key(&public_armored),
    ) {
        (Ok(private), Ok(public)) => (private, public),
        (Err(error), _) | (_, Err(error)) => {
            eprintln!("{}: skips {}: {error}", openpgp.name(), user.name);
            return Ok(());
        }
    };
    let signer = Signer {
        key: &private,
        passphrase: user.passphrase,
    };
    let message = block_on(crypto::encrypt_message(SECRET.as_bytes(), &[&public]))?;
    let signed = block_on(crypto::sign_and_encrypt(
        SECRET,
        std::slice::from_ref(&signer),
        &[&public],
    ))?;
    let (_, session_key) = block_on(crypto::decrypt_message_keeping_session_key(
        &message,
        &private,
        user.passphrase,
    ))?;
    let engine = openpgp.name();
    let algorithms = user.algorithms;

    let timing = measure(iterations, || {
        openpgp.parse_private_key(&private_armored)?;
        Ok(())
    })?;
    print_row(
        engine,
        &format!("{algorithms}: read the private key"),
        &timing,
    );

    let timing = measure(iterations, || {
        block_on(crypto::encrypt_message(SECRET.as_bytes(), &[&public]))?;
        Ok(())
    })?;
    print_row(engine, &format!("{algorithms}: encrypt"), &timing);

    let timing = measure(iterations, || {
        block_on(crypto::sign_and_encrypt(
            SECRET,
            std::slice::from_ref(&signer),
            &[&public],
        ))?;
        Ok(())
    })?;
    print_row(engine, &format!("{algorithms}: sign and encrypt"), &timing);

    let timing = measure(iterations, || {
        block_on(crypto::decrypt_message(&message, &private, user.passphrase))?;
        Ok(())
    })?;
    print_row(engine, &format!("{algorithms}: decrypt"), &timing);

    let timing = measure(iterations, || {
        block_on(crypto::decrypt_and_verify(
            &signed,
            &private,
            user.passphrase,
            &[&public],
        ))?;
        Ok(())
    })?;
    print_row(
        engine,
        &format!("{algorithms}: decrypt and verify"),
        &timing,
    );

    let timing = measure(iterations, || {
        block_on(openpgp.decrypt_with_session_key(&message, &session_key))?;
        Ok(())
    })?;
    print_row(
        engine,
        &format!("{algorithms}: decrypt with the session key"),
        &timing,
    );
    Ok(())
}

fn bench_sharing(openpgp: &OpenPgp, iterations: usize) -> BenchResult<()> {
    let recipients = SHARED_WITH
        .iter()
        .map(|name| Ok(openpgp.parse_public_key(&armored_key(&format!("{name}_public.asc"))?)?))
        .collect::<BenchResult<Vec<PublicKey>>>()?;
    let recipients: Vec<&PublicKey> = recipients.iter().collect();
    let timing = measure(iterations, || {
        block_on(crypto::encrypt_message(SECRET.as_bytes(), &recipients))?;
        Ok(())
    })?;
    print_row(openpgp.name(), "share: encrypt for 5 users", &timing);
    Ok(())
}

/// Messages a batch decrypts: v5 metadata for one key, each with its session key.
struct Batch {
    algorithms: &'static str,
    private: String,
    passphrase: &'static str,
    messages: Vec<(String, SessionKey)>,
}

/// `count` metadata for `user`, written and read once by rPGP.
fn batch(
    name: &str,
    passphrase: &'static str,
    algorithms: &'static str,
    count: usize,
) -> BenchResult<Batch> {
    let rpgp = OpenPgp::rpgp();
    let private = armored_key(&format!("{name}_private.asc"))?;
    let private_key = rpgp.parse_private_key(&private)?;
    let public_key = rpgp.parse_public_key(&armored_key(&format!("{name}_public.asc"))?)?;
    let messages = (0..count)
        .map(|_| {
            let message = block_on(crypto::encrypt_message(METADATA.as_bytes(), &[&public_key]))?;
            let (_, session_key) = block_on(crypto::decrypt_message_keeping_session_key(
                &message,
                &private_key,
                passphrase,
            ))?;
            Ok((message, session_key))
        })
        .collect::<BenchResult<_>>()?;
    Ok(Batch {
        algorithms,
        private,
        passphrase,
        messages,
    })
}

type Decryption<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>, CryptoError>> + 'a>>;

/// Poll every one of `decryptions` until all are done: an engine that runs them off the polling
/// thread runs them side by side.
fn join_all(mut decryptions: Vec<Decryption<'_>>) -> BenchResult<()> {
    let mut done = vec![false; decryptions.len()];
    block_on(std::future::poll_fn(|context| {
        let mut pending = false;
        for (decryption, done) in decryptions.iter_mut().zip(done.iter_mut()) {
            if *done {
                continue;
            }
            match decryption.as_mut().poll(context) {
                Poll::Ready(result) => {
                    *done = true;
                    if let Err(error) = result {
                        return Poll::Ready(Err(error));
                    }
                }
                Poll::Pending => pending = true,
            }
        }
        if pending {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }))?;
    Ok(())
}

fn print_batch_row(engine: &str, operation: &str, count: usize, elapsed: Duration) {
    println!(
        "| {engine} | {operation} | {count} | {} | {:.3} |",
        milliseconds(elapsed),
        elapsed.as_secs_f64() * 1000.0 / f64::from(u32::try_from(count).unwrap_or(u32::MAX))
    );
}

/// Decrypt every message of `batch` once, after the key is unlocked: one at a time with the
/// private key, side by side with the private key (a few per CPU at a time, as a batch decrypts
/// on its workers), one at a time with the session keys.
fn bench_batch(openpgp: &OpenPgp, batch: &Batch) -> BenchResult<()> {
    let private = openpgp.parse_private_key(&batch.private)?;
    let (first, _) = &batch.messages[0];
    block_on(crypto::decrypt_message(first, &private, batch.passphrase))?;
    let (engine, count, algorithms) = (openpgp.name(), batch.messages.len(), batch.algorithms);

    let start = Instant::now();
    for (message, _) in &batch.messages {
        block_on(crypto::decrypt_message(message, &private, batch.passphrase))?;
    }
    print_batch_row(
        engine,
        &format!("{algorithms}: one at a time"),
        count,
        start.elapsed(),
    );

    let window = 4 * std::thread::available_parallelism().map_or(4, std::num::NonZero::get);
    let start = Instant::now();
    for messages in batch.messages.chunks(window) {
        join_all(
            messages
                .iter()
                .map(|(message, _)| -> Decryption<'_> {
                    Box::pin(crypto::decrypt_message(message, &private, batch.passphrase))
                })
                .collect(),
        )?;
    }
    print_batch_row(
        engine,
        &format!("{algorithms}: side by side"),
        count,
        start.elapsed(),
    );

    let start = Instant::now();
    for (message, session_key) in &batch.messages {
        block_on(openpgp.decrypt_with_session_key(message, session_key))?;
    }
    print_batch_row(
        engine,
        &format!("{algorithms}: with the session keys"),
        count,
        start.elapsed(),
    );
    Ok(())
}

fn main() -> BenchResult<()> {
    let iterations = std::env::var("BENCH_ITERATIONS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|&value: &usize| value > 0)
        .unwrap_or(50);

    #[allow(unused_mut)]
    let mut engines = vec![OpenPgp::rpgp()];
    #[cfg(feature = "openpgpjs")]
    engines.push(OpenPgp::openpgpjs()?);
    #[cfg(feature = "gopenpgp")]
    engines.push(OpenPgp::gopenpgp());
    #[cfg(feature = "sequoia")]
    engines.push(OpenPgp::sequoia());
    #[cfg(feature = "pqc")]
    engines.push(OpenPgp::rpgp_post_quantum());

    println!(
        "{} runs per operation, on {} {}\n",
        iterations,
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    println!("| Engine | Operation | Median (ms) | p95 (ms) |");
    println!("|---|---|---:|---:|");
    for openpgp in &engines {
        for user in &USERS {
            // Sequoia on Nettle reads a v6 ML-DSA key, but cannot check its binding signatures.
            if let Err(error) = bench_user(openpgp, user, iterations) {
                eprintln!("{}: skips {}: {error}", openpgp.name(), user.name);
            }
        }
        bench_sharing(openpgp, iterations)?;
    }

    let batches: Vec<usize> = std::env::var("BENCH_BATCHES")
        .unwrap_or_else(|_| "1000,10000".into())
        .split(',')
        .filter_map(|count| count.trim().parse().ok())
        .filter(|&count| count > 0)
        .collect();
    if !batches.is_empty() {
        println!("\n| Engine | v5 metadata | Count | Total (ms) | Per message (ms) |");
        println!("|---|---|---:|---:|---:|");
    }
    for &count in &batches {
        let keys = [
            batch("metadata", "", "shared metadata key, RSA-2048", count)?,
            batch("erin", "erin-passphrase", "Ed25519/X25519", count)?,
        ];
        for openpgp in &engines {
            for batch in &keys {
                if let Err(error) = bench_batch(openpgp, batch) {
                    eprintln!("{}: skips the batch: {error}", openpgp.name());
                }
            }
        }
    }

    println!("\n| Engine | Keys | Public key | Private key | Secret | Signed secret |");
    println!("|---|---|---:|---:|---:|---:|");
    for openpgp in &engines {
        for user in &USERS {
            if let Ok(Some([public, private, message, signed])) = sizes(openpgp, user) {
                println!(
                    "| {} | {} | {public} | {private} | {message} | {signed} |",
                    openpgp.name(),
                    user.algorithms
                );
            }
        }
    }
    Ok(())
}
