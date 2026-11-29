use super::*;

struct TestAccounts {
    name: Option<&'static str>,
    uid: Option<u32>,
}
impl Accounts for TestAccounts {
    fn name(&self, _: u32) -> Option<String> {
        self.name.map(str::to_owned)
    }
    fn uid(&self, _: &str) -> Option<u32> {
        self.uid
    }
}

#[test]
fn peer_identity_refusals_and_exact_refused_name_match() {
    let accounts = TestAccounts {
        name: Some("synthetic-user"),
        uid: Some(42),
    };
    for uid in [Some(0), Some(100)] {
        assert_eq!(
            identify(uid, 100, &[], &accounts).refusal,
            Some("os_account_refused")
        );
    }
    assert_eq!(
        identify(None, 100, &[], &accounts).refusal,
        Some("os_account_unknown")
    );
    assert_eq!(
        identify(Some(42), 100, &["synthetic-user".into()], &accounts).refusal,
        Some("os_account_refused")
    );
    assert!(
        identify(Some(42), 100, &["Synthetic-user".into()], &accounts)
            .refusal
            .is_none()
    );
    assert_eq!(
        identify(Some(43), 100, &[], &accounts).refusal,
        Some("os_account_unknown")
    );
    assert_eq!(
        identify(
            Some(42),
            100,
            &[],
            &TestAccounts {
                name: None,
                uid: Some(42)
            }
        )
        .refusal,
        Some("os_account_unknown")
    );
    assert_eq!(
        identify(
            Some(42),
            100,
            &[],
            &TestAccounts {
                name: Some("synthetic-user"),
                uid: None
            }
        )
        .refusal,
        Some("os_account_unknown")
    );
}

#[tokio::test]
async fn kernel_peer_credentials_and_real_account_roundtrip_use_the_test_process() {
    let (stream, _) = UnixStream::pair().unwrap();
    // SAFETY: geteuid reads this process's UID and has no preconditions.
    let uid = unsafe { libc::geteuid() };
    assert_eq!(stream.peer_cred().unwrap().uid(), uid);
    let name = tokio::task::spawn_blocking(move || SystemAccounts.name(uid))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(SystemAccounts.uid(&name), Some(uid));
    let peer = identify(Some(uid), uid, &[], &SystemAccounts);
    assert_eq!(peer.name.as_deref(), Some(name.as_str()));
    assert_eq!(peer.refusal, Some("os_account_refused"));
}

fn socket_config(path: PathBuf) -> LocalSocketConfig {
    LocalSocketConfig {
        path: Some(path),
        operations: vec!["identity_token".into()],
        refused_os_accounts: vec![],
    }
}

#[tokio::test]
async fn bind_permissions_cleanup_and_preexisting_paths_are_safe() {
    let directory = tempfile::tempdir_in("/tmp").unwrap();
    let path = directory.path().join("local.sock");
    let bound = BoundLocalSocket::bind(socket_config(path.clone())).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o666
    );
    assert!(BoundLocalSocket::bind(socket_config(path.clone())).is_err());
    drop(bound);
    assert!(!path.exists());
    std::fs::write(&path, b"keep").unwrap();
    assert!(BoundLocalSocket::bind(socket_config(path.clone())).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"keep");
    std::fs::remove_file(&path).unwrap();
    let bound = BoundLocalSocket::bind(socket_config(path.clone())).unwrap();
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, b"replacement").unwrap();
    drop(bound);
    assert_eq!(std::fs::read(&path).unwrap(), b"replacement");
}

#[tokio::test]
async fn bind_rejects_symlink_and_writable_parent_directories() {
    let directory = tempfile::tempdir_in("/tmp").unwrap();
    let real = directory.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let alias = directory.path().join("alias");
    std::os::unix::fs::symlink(&real, &alias).unwrap();
    assert!(BoundLocalSocket::bind(socket_config(alias.join("local.sock"))).is_err());
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(BoundLocalSocket::bind(socket_config(real.join("local.sock"))).is_err());
    assert!(!real.join("local.sock").exists());
}
