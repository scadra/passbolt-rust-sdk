#!/usr/bin/env bash
# Publish the SDK, the KeePass library and the CLI on crates.io as `<prefix>-passbolt-sdk`,
# `<prefix>-passbolt-keepass` and `<prefix>-passbolt-cli`; the code keeps `passbolt_sdk` and
# `passbolt_keepass`, and the binary stays `passbolt`.
# Usage: scripts/publish-crates.sh <prefix> [cargo publish option...], e.g. --dry-run.
# It rewrites the manifests of the checkout: run it in CI or in a throwaway copy.
# The release runs it twice: with --dry-run and no token, to build and check the crates, then
# with --no-verify and the token, to upload them without building anything.
set -euo pipefail
cd "$(dirname "$0")/.."

if (( $# < 1 )); then
  echo "usage: $0 <prefix> [cargo publish option...]" >&2
  exit 1
fi
prefix="$1"
shift
sdk="$prefix-passbolt-sdk"
keepass="$prefix-passbolt-keepass"
cli="$prefix-passbolt-cli"
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' crates/passbolt-sdk/Cargo.toml | head -n 1)

# The manifests are rewritten once: a second run, as the upload after a --dry-run, keeps them.
if ! grep -q "^name = \"$sdk\"$" crates/passbolt-sdk/Cargo.toml; then
  # The repository of the workflow, if any: crates.io links to it.
  repository="${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY:-}"
  for crate in sdk keepass cli; do
    name="$prefix-passbolt-$crate"
    line="name = \"$name\""
    [[ -n "${GITHUB_REPOSITORY:-}" ]] && line="$line\nrepository = \"$repository\""
    sed -i "s|^name = \"passbolt-$crate\"$|$line|" "crates/passbolt-$crate/Cargo.toml"
  done
  for crate in sdk keepass; do
    printf '\n[lib]\nname = "passbolt_%s"\n' "$crate" >> "crates/passbolt-$crate/Cargo.toml"
  done
  # The dependents keep their `passbolt-sdk` and `passbolt-keepass` keys, now naming the
  # published packages and version: crates.io refuses a dependency known by its path alone.
  for manifest in crates/*/Cargo.toml; do
    for crate in sdk keepass; do
      sed -i "s|^passbolt-$crate = { path = |passbolt-$crate = { package = \"$prefix-passbolt-$crate\", version = \"=$version\", path = |" \
        "$manifest"
    done
  done
fi

# All at once: the KeePass library and the CLI are checked against the SDK about to be published.
cargo publish --allow-dirty -p "$sdk" -p "$keepass" -p "$cli" "$@"
