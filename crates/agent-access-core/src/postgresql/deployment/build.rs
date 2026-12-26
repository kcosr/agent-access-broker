//! Exact release identity. A compatibility declaration cannot substitute for
//! measuring the running program and its configured artifacts.

use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read},
    path::Path,
    sync::OnceLock,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{DeploymentError, encoding::fingerprint};
use crate::{BrokerConfig, imports::is_command_name};

type Hash = [u8; 32];
type Result<T> = std::result::Result<T, DeploymentError>;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildIdentity {
    executable_sha256: Hash,
    provenance_sha256: Hash,
    artifacts: BTreeMap<String, Hash>,
}

impl BuildIdentity {
    pub fn new(
        executable_sha256: Hash,
        provenance_sha256: Hash,
        artifacts: BTreeMap<String, Hash>,
    ) -> Result<Self> {
        let build = Self {
            executable_sha256,
            provenance_sha256,
            artifacts,
        };
        if !build.is_valid() {
            return Err(DeploymentError::Invalid);
        }
        Ok(build)
    }

    pub(super) fn is_valid(&self) -> bool {
        self.executable_sha256 != [0; 32]
            && self.provenance_sha256 != [0; 32]
            && self.artifacts.iter().all(|(id, digest)| {
                *digest != [0; 32]
                    && (id == "portal" || id.strip_prefix("command:").is_some_and(is_command_name))
            })
    }

    /// Pass the linking host's complete, in-process build status, including
    /// assembly, package, source and module provenance. Do this on a blocking
    /// worker. Only the running image is immutable over the process lifetime.
    pub fn measure(status: &impl Serialize, config: &BrokerConfig) -> Result<Self> {
        let status = serde_json::to_value(status).map_err(|_| DeploymentError::Invalid)?;
        if !["assembly", "host", "sdk"]
            .iter()
            .all(|key| status[key].is_object())
            || !status["modules"].is_array()
            || !status["inventoryFingerprint"].is_string()
        {
            return Err(DeploymentError::Invalid);
        }
        let provenance = fingerprint(b"broker-build-v1", &status)?;
        let mut artifacts = BTreeMap::new();
        if config.portal.enabled {
            let root = config
                .portal
                .static_dir
                .as_deref()
                .ok_or(DeploymentError::Invalid)?;
            let digest = portal(Path::new(root)).map_err(|_| DeploymentError::Invalid)?;
            artifacts.insert("portal".to_owned(), digest);
        }
        for (name, command) in &config.command_imports {
            let path = Path::new(&command.path);
            if !Path::new(&command.working_dir).is_dir() || !executable(path) {
                return Err(DeploymentError::Invalid);
            }
            let digest = hash_file(path).map_err(|_| DeploymentError::Invalid)?;
            artifacts.insert(format!("command:{name}"), digest);
        }
        Self::new(running_image()?, provenance, artifacts)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(byte: u8) -> Self {
        Self::new([byte; 32], [1; 32], BTreeMap::new()).unwrap()
    }
}

fn running_image() -> Result<Hash> {
    static IMAGE: OnceLock<Result<Hash>> = OnceLock::new();
    IMAGE
        .get_or_init(|| {
            // On Linux this still identifies the process's actual image after
            // an atomic upgrade has replaced the directory entry.
            #[cfg(target_os = "linux")]
            let path = Path::new("/proc/self/exe");
            #[cfg(not(target_os = "linux"))]
            let path = &std::env::current_exe().map_err(|_| DeploymentError::Invalid)?;
            hash_file(path).map_err(|_| DeploymentError::Invalid)
        })
        .clone()
}

#[cfg(unix)]
fn executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata()
        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn executable(path: &Path) -> bool {
    path.is_file()
}

fn hash_file(path: &Path) -> io::Result<Hash> {
    if !path.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut source = fs::File::open(path)?;
    let mut hash = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let read = source.read(&mut buf)?;
        if read == 0 {
            return Ok(hash.finalize().into());
        }
        hash.update(&buf[..read]);
    }
}

fn portal(root: &Path) -> io::Result<Hash> {
    // Use logical relative asset names. Never follow nested symlinks into
    // unrelated content or include absolute directory names in the release.
    let mut files = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                stack.push(entry.path());
            } else if kind.is_file() {
                let path = entry.path();
                let name = path
                    .strip_prefix(root)
                    .ok()
                    .and_then(Path::to_str)
                    .ok_or(io::ErrorKind::InvalidData)?;
                files.insert(name.to_owned(), hash_file(&path)?);
            } else {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
    }
    if !files.contains_key("index.html") {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut hash = Sha256::new();
    hash.update(b"broker-portal-v1");
    for (name, digest) in files {
        hash.update((name.len() as u64).to_be_bytes());
        hash.update(name.as_bytes());
        hash.update(digest);
    }
    Ok(hash.finalize().into())
}
