//! [`OsFetch`]: a text secret from the operating system's own credential
//! store, with no dependency.
//!
//! - **Windows**: a generic credential in Credential Manager, read with
//!   `CredReadW`. The target name is the configured name. Credential
//!   Manager and `cmdkey` store a password as UTF-16; it is returned as
//!   UTF-8.
//! - **macOS**: a generic password in the Keychain, read with
//!   `SecItemCopyMatching`. The service is the configured name; the first
//!   item for it is read, whatever its account. `security
//!   add-generic-password -s <name> -a <account> -w <secret>` stores one.
//!   A read never prompts: an item this program is not yet allowed to read,
//!   or a locked keychain, is an error at once (see `macos.rs`). Prompts
//!   are off for the whole process for the length of one read, so other
//!   code in the program cannot prompt in that moment either.
//! - **Other Unix systems**: a systemd credential, the file named by the
//!   configured name in `$CREDENTIALS_DIRECTORY` (`LoadCredential=`,
//!   `LoadCredentialEncrypted=`, or `SetCredential=` in the service's
//!   unit). One trailing newline is removed. Secret Service is not read:
//!   it needs D-Bus and a desktop session, which servers do not have.
//!
//! A missing secret is [`Error::SecretNotFound`](crate::Error::SecretNotFound);
//! a store that cannot be reached, or a secret that is not text, is
//! [`Error::Acquisition`](crate::Error::Acquisition).
//!
//! # Copies
//!
//! The bytes returned are in a [`RawKey`], wiped on drop, and every buffer
//! this module fills on the way (the UTF-16 conversion, the file read) is
//! wiped before it is freed. Copies made by the operating system (the
//! buffer `CredReadW` returns, freed with `CredFree`; the `CFData` the
//! Keychain returns, released with `CFRelease`) are freed by the system's
//! own calls, which do not wipe them.

use alloc::borrow::Cow;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use super::{FetchContext, KeyFetch, RawKey};
use crate::Result;
use crate::error::Error;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(all(unix, not(target_os = "macos")))]
mod systemd;
#[cfg(windows)]
mod windows;

/// The fetcher's identifier in errors and audit records.
const SOURCE: &str = "os";

/// The longest name accepted, in bytes.
const MAX_NAME: usize = 255;

/// `KeyFetch` implementation that reads a text secret from the operating
/// system's credential store: Credential Manager on Windows, the Keychain
/// on macOS, systemd credentials on other Unix systems. See the module
/// docs for how each is read.
///
/// Unlike `KeychainFetch`, it brings in no dependency: the platform calls
/// are declared in this crate.
///
/// # Examples
///
/// ```no_run
/// use key_vault::{FetchContext, KeyFetch, OsFetch};
///
/// # fn main() -> Result<(), key_vault::Error> {
/// let fetcher = OsFetch::new("my-app.master")?;
/// let raw = fetcher.fetch(&FetchContext::new("master"))?;
/// # let _ = raw;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct OsFetch {
    name: String,
}

impl OsFetch {
    /// A fetcher for the secret named `name`: the Credential Manager target
    /// name, the Keychain service, or the systemd credential name.
    ///
    /// The name is not secret: it appears in error messages.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] when `name` is empty, longer than 255
    /// bytes, holds a NUL or a control character, or, so that one name
    /// works on every platform, holds `/` or `\` or is `.` or `..`.
    pub fn new(name: impl Into<String>) -> Result<Self> {
        let name = name.into();
        check_name(&name)?;
        Ok(Self { name })
    }

    /// The configured name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// Refuse a name that some store cannot hold.
fn check_name(name: &str) -> Result<()> {
    let bad = |why: &str| Err(Error::InvalidConfig(format!("OsFetch name {why}")));
    if name.is_empty() {
        return bad("is empty");
    }
    if name.len() > MAX_NAME {
        return bad("is longer than 255 bytes");
    }
    if name
        .chars()
        .any(|c| c.is_control() || c == '/' || c == '\\')
    {
        return bad("holds a control character, '/', or '\\'");
    }
    if name == "." || name == ".." {
        return bad("is '.' or '..'");
    }
    Ok(())
}

/// The error for a secret the store does not hold.
fn not_found(name: &str) -> Error {
    Error::SecretNotFound {
        source: Cow::Borrowed(SOURCE),
        name: name.to_string(),
    }
}

/// The error for a store that failed.
fn failed(reason: String) -> Error {
    Error::Acquisition {
        source: Cow::Borrowed(SOURCE),
        reason,
    }
}

impl KeyFetch for OsFetch {
    fn fetch(&self, _ctx: &FetchContext) -> Result<RawKey> {
        read(&self.name).map(RawKey::new)
    }

    fn describe(&self) -> Cow<'_, str> {
        Cow::Borrowed(SOURCE)
    }
}

#[cfg(windows)]
fn read(name: &str) -> Result<Vec<u8>> {
    windows::read(name)
}

#[cfg(target_os = "macos")]
fn read(name: &str) -> Result<Vec<u8>> {
    macos::read(name)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn read(name: &str) -> Result<Vec<u8>> {
    systemd::read(name)
}

#[cfg(not(any(unix, windows)))]
fn read(_name: &str) -> Result<Vec<u8>> {
    Err(failed(
        "no OS credential store on this platform".to_string(),
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn names_every_store_can_hold_are_accepted() {
        for name in ["a", "my-app.master", "nex-db site key", &"x".repeat(255)] {
            assert_eq!(OsFetch::new(name).unwrap().name(), name);
        }
    }

    #[test]
    fn other_names_are_refused() {
        for name in [
            "",
            ".",
            "..",
            "a/b",
            "a\\b",
            "a\0b",
            "a\nb",
            &"x".repeat(256),
        ] {
            assert!(
                matches!(OsFetch::new(name), Err(Error::InvalidConfig(_))),
                "{name:?}"
            );
        }
    }

    #[test]
    fn describe_is_os() {
        assert_eq!(OsFetch::new("a").unwrap().describe(), "os");
    }

    /// A name no test creates: not found, never a panic.
    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn a_missing_secret_is_not_found() {
        let name = format!("key-vault-test-missing-{}", std::process::id());
        let err = OsFetch::new(name.clone())
            .unwrap()
            .fetch(&FetchContext::new("k"))
            .unwrap_err();
        assert!(
            matches!(&err, Error::SecretNotFound { source, name: n } if source == "os" && *n == name),
            "{err:?}"
        );
    }
}
