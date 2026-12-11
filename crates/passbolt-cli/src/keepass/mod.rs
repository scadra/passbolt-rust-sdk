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
// @since         0.1.0

//! `KeePass` import and export: the files are read and written by `passbolt-keepass`; the CLI
//! lists the resources, reports, and replaces the export file safely.

pub use passbolt_keepass::{import, kdbx};

pub mod export {
    use std::path::Path;

    use anyhow::{Context, Result};
    pub use passbolt_keepass::export::{Credentials, KdbxVersion, TotpFormat};

    use crate::Client;

    /// Export Passbolt resources to a `KeePass` KDBX file, preserving folder hierarchy.
    ///
    /// If `folder_id` is provided, only resources inside that folder subtree are exported.
    /// The resources are listed as `list resource` lists them, their secrets decrypted by
    /// `workers` threads (0 = one per CPU). A resource that cannot be decrypted is reported
    /// and skipped.
    pub async fn export_keepass(
        client: &Client,
        output_path: &Path,
        credentials: &Credentials<'_>,
        version: KdbxVersion,
        totp_format: TotpFormat,
        folder_id: Option<&str>,
        workers: usize,
    ) -> Result<()> {
        if output_path.as_os_str().is_empty() {
            anyhow::bail!("the Filename cannot be empty");
        }
        println!("Getting Resources...");
        let (views, folders) = crate::cli::export::exported(client, folder_id, workers).await?;

        let mut report = None;
        save_replacing(output_path, |file| {
            report = Some(
                passbolt_keepass::export::export(
                    &views,
                    &folders,
                    credentials,
                    version,
                    totp_format,
                    file,
                )
                .with_context(|| format!("Cannot write KDBX to {}", output_path.display()))?,
            );
            Ok(())
        })?;
        let report = report.unwrap_or_default();
        for reason in &report.skipped {
            println!("\n{reason}");
        }
        for field in &report.renamed {
            eprintln!(
                "Warning: the custom field {:?} of {} is exported as {:?}",
                field.original_key, field.resource_name, field.new_key
            );
        }

        println!("Done");
        Ok(())
    }

    /// Write a sibling file then rename it over `path`: a failed export never damages the
    /// previous one. The file is readable by its owner only on Unix.
    pub fn save_replacing(
        path: &Path,
        write: impl FnOnce(&mut std::fs::File) -> Result<()>,
    ) -> Result<()> {
        let file_name = path
            .file_name()
            .with_context(|| format!("{} is not a file path", path.display()))?;
        let temporary = path.with_file_name(format!(
            ".{}.{}.tmp",
            file_name.to_string_lossy(),
            std::process::id()
        ));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let written = options
            .open(&temporary)
            .with_context(|| format!("Cannot create {}", temporary.display()))
            .and_then(|mut file| {
                write(&mut file)?;
                file.sync_all().context("Cannot flush the export")
            })
            .and_then(|()| {
                std::fs::rename(&temporary, path)
                    .with_context(|| format!("Cannot replace {}", path.display()))
            });
        if written.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        written
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn test_save_replacing_keeps_the_previous_file_when_writing_fails() {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("backup.kdbx");
            std::fs::write(&path, "previous backup").unwrap();

            let result = save_replacing(&path, |_| anyhow::bail!("disk full"));

            assert!(result.is_err());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "previous backup");
            assert_eq!(
                std::fs::read_dir(directory.path()).unwrap().count(),
                1,
                "temporary file left"
            );
        }

        #[test]
        fn test_save_replacing_replaces_the_file() {
            use std::io::Write;
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("backup.kdbx");
            std::fs::write(&path, "previous backup").unwrap();

            save_replacing(&path, |file| Ok(file.write_all(b"new backup")?)).unwrap();

            assert_eq!(std::fs::read_to_string(&path).unwrap(), "new backup");
        }
    }
}
