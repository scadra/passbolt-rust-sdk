---
title: Publishing
sidebar_position: 3
---

# Publishing

Release a version: push a tag, and `sdk.yml` publishes the packages it built and tested to each
registry you enabled.

A `vX.Y.Z` tag publishes to each registry whose repository variable is `true` (**Settings >
Secrets and variables > Actions**). A registry without its variable is skipped.

## Registries

| Variable | Registry, package | Credentials |
|---|---|---|
| `PUBLISH_NPM` | npm `@switch-case/passbolt-sdk` | Trusted Publishing, environment `npm` |
| `PUBLISH_PYPI` | PyPI `switch-case-passbolt-sdk` | Trusted Publishing, environment `pypi` |
| `PUBLISH_NUGET` | NuGet `SwitchCase.Passbolt.Sdk` | Trusted Publishing, environment `nuget`, secret `NUGET_USER` |
| `PUBLISH_RUBYGEMS` | RubyGems `switch-case-passbolt-sdk` | Trusted Publishing, environment `rubygems` |
| `PUBLISH_MAVEN` | Maven Central `<MAVEN_GROUP>:passbolt-sdk`, `:passbolt-sdk-android` | Secrets `MAVEN_CENTRAL_USERNAME`, `MAVEN_CENTRAL_PASSWORD` (Central Portal token), `MAVEN_GPG_PRIVATE_KEY` (armored), `MAVEN_GPG_PASSPHRASE` |
| `PUBLISH_CRATES` | crates.io `<CRATES_PREFIX>-passbolt-sdk`, `-passbolt-keepass`, `-passbolt-cli` | Secret `CARGO_REGISTRY_TOKEN` |

- `MAVEN_GROUP` defaults to `io.github.scadra`, a namespace Central verifies through GitHub.
- `CRATES_PREFIX` defaults to `switch-case`. The CLI is published with the two libraries it is
  built on: crates.io refuses a crate that depends on one it does not hold.
- The package names of the other registries are in `packaging/` and
  `crates/passbolt-ffi/pyproject.toml`.

## Git repositories

Go, SwiftPM and Packagist (PHP) install from a Git repository rather than a registry. A release commits the
package to its repository and tags it, with the secret `SDK_REPOSITORIES_TOKEN`.

| Variable | Repository (variable to change it) | Tag |
|---|---|---|
| `PUBLISH_GO` | `scadra/passbolt-sdk-go` (`GO_REPOSITORY`): the module, static libraries included | `v<version>` |
| `PUBLISH_PHP` | `scadra/passbolt-sdk-php` (`PHP_REPOSITORY`): `composer.json`, the sources and the native libraries; submit the repository to Packagist once, which then follows its tags | `v<version>` |
| `PUBLISH_SWIFT` | `scadra/passbolt-sdk-swift` (`SWIFT_REPOSITORY`): `Package.swift` and the bindings; the XCFramework stays in the release, `Package.swift` naming its URL and checksum | `<version>` |

## Set up each registry

With Trusted Publishing, the registry trusts the workflow itself: there is no secret to keep or
renew. Each registry declares the same publisher: owner `scadra`, repository `passbolt-rust-sdk`,
workflow `sdk.yml`, and the environment of the table above.

| Registry | What to set up |
|---|---|
| npm | An organization `switch-case` (free plan), and a trusted publisher in the settings of the package `@switch-case/passbolt-sdk` (**Settings > Trusted Publisher**, GitHub Actions). The provenance comes with it, and requires the `repository` of `packaging/js/package.json` to name this repository. Once a release has passed, delete the secret `NPM_TOKEN` and revoke its token: the workflow no longer reads it. |
| PyPI | An account with 2FA, and a pending publisher (**Account > Publishing**) for the project `switch-case-passbolt-sdk`. |
| NuGet | A trusted publishing policy for the owner `switch-case`, scope "Push new packages and package versions", package `SwitchCase.Passbolt.Sdk`. The secret `NUGET_USER` is the nuget.org profile name. |
| RubyGems | An account with MFA, and a pending trusted publisher for the gem `switch-case-passbolt-sdk`. |
| Maven Central | Sign in to central.sonatype.com with GitHub, which verifies `io.github.scadra`; a user token; a GPG signing key, its public part sent to `keys.openpgp.org`. |
| Go, Swift and PHP repositories | Three repositories, and a fine-grained personal access token with "Contents: read and write" on them, as `SDK_REPOSITORIES_TOKEN`. |
| crates.io | A verified e-mail, and an API token with the `publish-new` and `publish-update` scopes for `switch-case-passbolt-*`. Once the crates exist, Trusted Publishing can replace it. |

:::caution
A publication is final on most registries: a version can be yanked or unlisted, not replaced.
:::

## Release a version

### 1. Tag the commit

The commit is on `master`, and the `CI` workflow has passed on it, or is running: the release
waits for it, and publishes nothing if it fails. The tag names the version:

```bash
git fetch origin
git tag -a v0.1.2 origin/master -m "passbolt-rust-sdk 0.1.2"
git push origin v0.1.2
```

On a `vX.Y.Z` tag, `scripts/set-version.sh` gives every crate the version `X.Y.Z` in the CI's
checkout, so the packages, the CLI's `--version` and the crates.io upload carry it. The versions
in the `Cargo.toml` files only name the builds that are not releases.

### 2. Let the workflow publish

`sdk.yml` then:

1. checks the tag has the `vX.Y.Z` form and its commit is on `master` (the `Version` job), before
   anything is built;
2. cancels the run of `master` for the same commit, if it has not ended: it builds the same
   packages, on the same few macOS runners;
3. builds and tests the CLI and the packages, with no secret and no right to write;
4. waits for the `CI` workflow to have passed on `master` for the tagged commit (the `CI passed`
   job);
5. attaches the packages, with their `SHA256SUMS`, to a GitHub release (the `GitHub release` job,
   the only one that may write to the repository);
6. publishes the packages to each enabled registry and Git repository.

`scripts/release-check.sh` makes the checks of the steps 1 and 4. The workflow cannot check who
may create a `v*` tag: restrict it with a tag ruleset of the repository (**Settings > Rules**),
which also forbids moving or deleting a release tag, and give the environments `npm`, `pypi`,
`nuget` and `rubygems` the same tag rule (**Settings > Environments > Deployment branches and
tags**).

The actions of the workflows are pinned to a commit, with the version in a comment, and the
gitleaks image of `ci.yml` to its digest: to update one, change both.

A version a registry already holds is refused there: each release needs a version none of them
has published.

:::note
An annotated tag carries the date `GIT_COMMITTER_DATE` gives it. The GitHub release and the
registries keep the date they were published at.
:::

## Related

- [Bindings and CI](bindings-and-ci.md): what `sdk.yml` builds and tests.
- [Installation](../getting-started/installation.md): how users install a release.
