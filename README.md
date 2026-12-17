> **⚠️ Warning: this project is not stable.** It is a work in progress and may change or break at
> any time. Any use is at your own risk: Passbolt SA accepts no responsibility for it.

	      ____                  __          ____
	     / __ \____  _____ ____/ /_  ____  / / /_
	    / /_/ / __ `/ ___/ ___/ __ \/ __ \/ / __/
	   / ____/ /_/ (__  |__  ) /_/ / /_/ / / /_
	  /_/    \__,_/____/____/_.___/\____/_/\__/

	Open source password manager for teams
	(c) 2025 Passbolt SA
	https://www.passbolt.com

## License

Passbolt - Open source password manager for teams

(c) 2025 Passbolt SA

This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General
Public License (AGPL) as published by the Free Software Foundation version 3.

The name "Passbolt" is a registered trademark of Passbolt SA, and Passbolt SA hereby declines to grant a trademark
license to "Passbolt" pursuant to the GNU Affero General Public License version 3 Section 7(e), without a separate
agreement with Passbolt SA.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied
warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License along with this program. If not,
see [GNU Affero General Public License v3](http://www.gnu.org/licenses/agpl-3.0.html).

## About passbolt

Passbolt is an open source password manager for teams. It allows to securely share and store credentials.
For instance, the wifi password of your office, or the administrator password of a router, or your organisation social
media account password, all of them can be secured using Passbolt.

You can try a demo of passbolt at [https://demo.passbolt.com](https://demo.passbolt.com).

## About passbolt-rs

A fast, secure CLI and SDK for [Passbolt](https://www.passbolt.com/) — written in Rust.

[![CI](https://github.com/scadra/passbolt-rust-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/scadra/passbolt-rust-sdk/actions/workflows/ci.yml)
[![SDK and CLI builds](https://github.com/scadra/passbolt-rust-sdk/actions/workflows/sdk.yml/badge.svg)](https://github.com/scadra/passbolt-rust-sdk/actions/workflows/sdk.yml)
[![Documentation](https://img.shields.io/badge/docs-scadra.github.io-d40101)](https://scadra.github.io/passbolt-rust-sdk/)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)

| | Package |
|---|---|
| CLI | [![Release](https://img.shields.io/github/v/release/scadra/passbolt-rust-sdk?label=release)](https://github.com/scadra/passbolt-rust-sdk/releases) [![crates.io](https://img.shields.io/crates/v/switch-case-passbolt-cli?label=crates.io)](https://crates.io/crates/switch-case-passbolt-cli) |
| Rust | [![crates.io](https://img.shields.io/crates/v/switch-case-passbolt-sdk?label=crates.io)](https://crates.io/crates/switch-case-passbolt-sdk) |
| JavaScript / TypeScript | [![npm](https://img.shields.io/npm/v/@switch-case/passbolt-sdk?label=npm)](https://www.npmjs.com/package/@switch-case/passbolt-sdk) |
| Python | [![PyPI](https://img.shields.io/pypi/v/switch-case-passbolt-sdk?label=PyPI)](https://pypi.org/project/switch-case-passbolt-sdk/) |
| Java | [![Maven Central](https://img.shields.io/maven-central/v/io.github.scadra/passbolt-sdk?label=Maven%20Central)](https://central.sonatype.com/artifact/io.github.scadra/passbolt-sdk) |
| Android | [![Maven Central](https://img.shields.io/maven-central/v/io.github.scadra/passbolt-sdk-android?label=Maven%20Central)](https://central.sonatype.com/artifact/io.github.scadra/passbolt-sdk-android) |
| .NET | [![NuGet](https://img.shields.io/nuget/v/SwitchCase.Passbolt.Sdk?label=NuGet)](https://www.nuget.org/packages/SwitchCase.Passbolt.Sdk) |
| Ruby | [![RubyGems](https://img.shields.io/gem/v/switch-case-passbolt-sdk?label=RubyGems)](https://rubygems.org/gems/switch-case-passbolt-sdk) |
| PHP | [![Packagist](https://img.shields.io/packagist/v/switch-case/passbolt-sdk?label=Packagist)](https://packagist.org/packages/switch-case/passbolt-sdk) |
| Go | [![Go Reference](https://pkg.go.dev/badge/github.com/scadra/passbolt-sdk-go.svg)](https://pkg.go.dev/github.com/scadra/passbolt-sdk-go) |
| Swift (iOS, macOS) | [![Swift Package](https://img.shields.io/github/v/tag/scadra/passbolt-sdk-swift?label=Swift%20Package)](https://github.com/scadra/passbolt-sdk-swift) |

No OpenSSL dependency: pure Rust TLS and OpenPGP.
The workspace also ships the `passbolt-sdk` library and its WASM and FFI bindings.

# Contributing

Please check [CONTRIBUTING.md](CONTRIBUTING.md) for more information about how to get involved.

## Reporting a security Issue

If you've found a security related issue in Passbolt, please don't open an issue on GitHub. Follow our responsible disclosure process: https://www.passbolt.com/docs/contribute/security/vulnerability/.

# Quick how-to

```bash
# Install (Rust 1.88+, no OpenSSL), or take the binary of a release
cargo install --path crates/passbolt-cli

# Save your settings, then pin the server's identity
passbolt configure \
  --server-address https://passbolt.example.com \
  --user-private-key-file ~/passbolt-private.asc \
  --user-password "my-passphrase"
passbolt verify

# Read and write
passbolt list resource
passbolt get resource --id <UUID>
passbolt create resource --name "GitHub" --username "john" --uri https://github.com
```

## Documentation

The documentation is in [`docs/`](docs/README.md), also published as a site on
[GitHub Pages](https://scadra.github.io/passbolt-rust-sdk/):

- [Installation](docs/getting-started/installation.md), step by step, and [quick start](docs/getting-started/quick-start.md)
- [Concepts](docs/concepts.md): keys, v4 and v5 resources, metadata keys, permissions
- [CLI](docs/cli/README.md): [configuration](docs/cli/configuration.md),
  [authentication and MFA](docs/cli/authentication.md), [commands](docs/cli/commands/README.md),
  [output](docs/cli/output.md), [filters](docs/cli/filters.md), [terminal UI](docs/cli/tui.md),
  [troubleshooting](docs/cli/troubleshooting.md)
- [SDK](docs/sdk/README.md): [Rust](docs/sdk/rust.md), [JavaScript/TypeScript](docs/sdk/javascript.md),
  [Python](docs/sdk/python.md), [Java](docs/sdk/java.md), [Android](docs/sdk/android.md),
  [.NET](docs/sdk/dotnet.md), [Go](docs/sdk/go.md), [Ruby](docs/sdk/ruby.md), [PHP](docs/sdk/php.md),
  [Swift](docs/sdk/swift.md),
  [API reference](docs/sdk/api.md), [upgrading](docs/sdk/upgrading.md)
- [Guides](docs/guides/README.md): CI, scripting, `exec`, rotation, backups, migration, sharing
- [Agent skill](skills/passbolt-sdk/SKILL.md): what a coding agent needs to know before it calls the SDK
- [Security](docs/security/README.md)
- [Development](docs/contributing/development.md), [architecture](docs/contributing/architecture.md),
  [bindings and CI](docs/contributing/bindings-and-ci.md), [publishing](docs/contributing/publishing.md),
  [dependencies](docs/contributing/dependencies.md)

# Credits

https://www.passbolt.com/credits
