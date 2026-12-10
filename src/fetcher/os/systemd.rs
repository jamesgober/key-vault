//! Unix systems other than macOS: a systemd credential, a file in
//! `$CREDENTIALS_DIRECTORY`.

use alloc::format;
use alloc::string::ToString;
use alloc::vec::Vec;
use std::io::{ErrorKind, Read};
use std::path::Path;

use zeroize::Zeroize;

use super::{failed, not_found};
use crate::Result;

/// The credential `name` from the directory systemd names in
/// `$CREDENTIALS_DIRECTORY`.
pub(super) fn read(name: &str) -> Result<Vec<u8>> {
    let Some(dir) = std::env::var_os("CREDENTIALS_DIRECTORY") else {
        return Err(failed(
            "CREDENTIALS_DIRECTORY is not set: the process was not started by systemd with \
             credentials"
                .to_string(),
        ));
    };
    read_in(Path::new(&dir), name)
}

/// The credential `name` in `dir`, one trailing newline removed.
pub(super) fn read_in(dir: &Path, name: &str) -> Result<Vec<u8>> {
    let mut file = match std::fs::File::open(dir.join(name)) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(not_found(name)),
        Err(e) => {
            return Err(failed(format!(
                "cannot open credential {name:?}: {}",
                e.kind()
            )));
        }
    };
    // Sized from the file so the buffer is not reallocated (a reallocation
    // would leave a copy behind); one byte more to see the end.
    let size = file
        .metadata()
        .ok()
        .and_then(|m| usize::try_from(m.len()).ok())
        .unwrap_or(0);
    let mut bytes = Vec::with_capacity(size.saturating_add(1).max(64));
    if let Err(e) = file.read_to_end(&mut bytes) {
        bytes.zeroize();
        return Err(failed(format!(
            "cannot read credential {name:?}: {}",
            e.kind()
        )));
    }
    if bytes.last() == Some(&b'\n') {
        let _ = bytes.pop();
        if bytes.last() == Some(&b'\r') {
            let _ = bytes.pop();
        }
    }
    Ok(bytes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::error::Error;

    struct Dir(std::path::PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn dir(tag: &str) -> Dir {
        let path =
            std::env::temp_dir().join(format!("key-vault-creds-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Dir(path)
    }

    #[test]
    fn a_credential_is_read_with_one_newline_removed() {
        let d = dir("read");
        std::fs::write(d.0.join("plain"), b"secret").unwrap();
        std::fs::write(d.0.join("line"), b"secret\n").unwrap();
        std::fs::write(d.0.join("crlf"), b"secret\r\n").unwrap();
        std::fs::write(d.0.join("two"), b"secret\n\n").unwrap();
        assert_eq!(read_in(&d.0, "plain").unwrap(), b"secret");
        assert_eq!(read_in(&d.0, "line").unwrap(), b"secret");
        assert_eq!(read_in(&d.0, "crlf").unwrap(), b"secret");
        assert_eq!(read_in(&d.0, "two").unwrap(), b"secret\n");
    }

    #[test]
    fn a_missing_credential_is_not_found() {
        let d = dir("missing");
        let err = read_in(&d.0, "absent").unwrap_err();
        assert!(
            matches!(&err, Error::SecretNotFound { source, name } if source == "os" && name == "absent"),
            "{err:?}"
        );
    }
}
