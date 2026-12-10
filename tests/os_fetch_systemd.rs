//! `OsFetch` on Unix systems other than macOS: systemd credentials from
//! `$CREDENTIALS_DIRECTORY`. One test in its own binary, since it sets the
//! process environment.

#![cfg(all(feature = "fetcher-os", unix, not(target_os = "macos")))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use key_vault::{Error, FetchContext, KeyFetch, OsFetch};

#[test]
fn credentials_are_read_from_the_credentials_directory() {
    let dir = std::env::temp_dir().join(format!("key-vault-credentials-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("app.master"), b"0123456789abcdef\n").unwrap();
    let fetcher = OsFetch::new("app.master").unwrap();
    let ctx = FetchContext::new("master");

    // SAFETY: the only test in this binary, so no other thread reads the
    // environment while it changes.
    unsafe { std::env::remove_var("CREDENTIALS_DIRECTORY") };
    assert!(matches!(
        fetcher.fetch(&ctx),
        Err(Error::Acquisition { source, .. }) if source == "os"
    ));

    // SAFETY: as above.
    unsafe { std::env::set_var("CREDENTIALS_DIRECTORY", &dir) };
    let raw = fetcher.fetch(&ctx).unwrap();
    assert_eq!(raw.expose_secret(), b"0123456789abcdef");
    assert!(matches!(
        OsFetch::new("absent").unwrap().fetch(&ctx),
        Err(Error::SecretNotFound { source, name }) if source == "os" && name == "absent"
    ));

    std::fs::remove_dir_all(&dir).unwrap();
}
