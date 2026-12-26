//! Protected local operator files. A signal can arrive during publication.
//! Readers must see either the complete request or no request at all.

use agent_access_core::postgresql::deployment::{
    DeploymentApproval, LocalDeployment, ReleaseApproval,
};
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fs::OpenOptions,
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

// An inspection includes the measured digest of every configured executable
// on both sides of an approval. Bound the complete request, including growth
// between the metadata check and the final read.
const LIMIT: u64 = 4 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Inspection {
    pub(super) expected: DeploymentApproval,
    pub(super) candidate: LocalDeployment,
}

pub(super) struct Output {
    file: NamedTempFile,
    path: PathBuf,
}

impl Output {
    /// Reserve a temporary file before a managed operation can change data.
    /// The final no-clobber publication also handles a concurrent publisher.
    pub(super) fn new(path: &Path) -> Result<Self> {
        ensure!(
            path.symlink_metadata()
                .is_err_and(|e| e.kind() == ErrorKind::NotFound),
            "choose a new private output file"
        );
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let file = NamedTempFile::new_in(parent)
            .map_err(|_| anyhow!("cannot create a private output file"))?;
        Ok(Self {
            file,
            path: path.to_owned(),
        })
    }

    pub(super) fn publish(mut self, value: &impl Serialize) -> Result<()> {
        let failure = || {
            anyhow!(
                "cannot publish the private file. Verify the database before repeating a change"
            )
        };
        serde_json::to_writer_pretty(&mut self.file, value).map_err(|_| failure())?;
        self.file.write_all(b"\n").map_err(|_| failure())?;
        ensure!(
            self.file.as_file().metadata().map_err(|_| failure())?.len() <= LIMIT,
            "private report exceeds the size limit"
        );
        self.file.as_file().sync_all().map_err(|_| failure())?;
        self.file
            .persist_noclobber(self.path)
            .map_err(|_| failure())?;
        Ok(())
    }
}

fn read<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let invalid = || anyhow!("invalid or unreadable approval file");
    let file = match options.open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(invalid()),
    };
    let metadata = file.metadata().map_err(|_| invalid())?;
    ensure!(
        metadata.is_file() && metadata.len() <= LIMIT,
        "approval must be a small regular file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid takes no arguments and has no preconditions.
        let uid = unsafe { libc::geteuid() };
        ensure!(
            metadata.uid() == uid
                && metadata.nlink() == 1
                && matches!(metadata.mode() & 0o7777, 0o400 | 0o600),
            "approval file must be private to the current user"
        );
    }
    let mut bytes = Vec::new();
    file.take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid())?;
    ensure!(
        bytes.len() as u64 <= LIMIT,
        "approval file exceeds the size limit"
    );
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| invalid())
}

pub(super) fn inspection(path: &Path) -> Result<Inspection> {
    read(path)?.ok_or_else(|| anyhow!("missing approval report from store verify"))
}

/// Only called on an explicit process reload. Absence selects the regular
/// reload path. Malformed or inaccessible files must stop the operation.
pub(crate) fn read_release_approval(path: &Path) -> Result<Option<ReleaseApproval>> {
    read(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn concurrent_publication_never_replaces_the_first_report() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("report.json");
        let first = Output::new(&path).unwrap();
        let second = Output::new(&path).unwrap();
        assert!(read_release_approval(&path).unwrap().is_none());
        first.publish(&7).unwrap();
        assert!(second.publish(&8).is_err());
        assert!(Output::new(&path).is_err());
        assert_eq!(read::<u32>(&path).unwrap(), Some(7));
        assert!(read_release_approval(&path).is_err());
    }

    #[test]
    fn malformed_and_oversized_files_do_not_select_normal_reload() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("request.json");
        Output::new(&path).unwrap().publish(&"invalid").unwrap();
        fs::write(&path, b"{").unwrap();
        assert!(read_release_approval(&path).is_err());
        let file = OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(LIMIT + 1).unwrap();
        assert!(read_release_approval(&path).is_err());
        let output = directory.path().join("large.json");
        let data = "x".repeat(LIMIT as usize);
        assert!(Output::new(&output).unwrap().publish(&data).is_err());
        assert!(!output.exists());
    }

    #[cfg(unix)]
    #[test]
    fn approval_is_one_private_regular_file() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("request.json");
        let alias = directory.path().join("other.json");
        Output::new(&path).unwrap().publish(&7).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read::<u32>(&path).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(read::<u32>(&path).unwrap(), Some(7));
        symlink(&path, &alias).unwrap();
        assert!(read::<u32>(&alias).is_err());
        fs::remove_file(&alias).unwrap();
        fs::hard_link(&path, &alias).unwrap();
        assert!(read::<u32>(&path).is_err());
    }
}
