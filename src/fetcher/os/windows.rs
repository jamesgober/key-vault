//! Windows: a generic credential in Credential Manager.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;

use zeroize::Zeroize;

use super::{failed, not_found};
use crate::Result;
use crate::win32::{
    CRED_TYPE_GENERIC, CREDENTIALW, CredFree, CredReadW, ERROR_NOT_FOUND, GetLastError,
};

/// `name` as a NUL-terminated UTF-16 string.
pub(super) fn wide(name: &str) -> Vec<u16> {
    name.encode_utf16().chain(core::iter::once(0)).collect()
}

/// The password of the generic credential `name`, as UTF-8.
pub(super) fn read(name: &str) -> Result<Vec<u8>> {
    let target = wide(name);
    let mut credential: *mut CREDENTIALW = core::ptr::null_mut();
    // SAFETY: `target` is a NUL-terminated UTF-16 string that outlives the
    // call, and `credential` is a valid out-pointer. On success the system
    // allocates the credential, freed below with `CredFree`.
    let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &raw mut credential) };
    if ok == 0 || credential.is_null() {
        // SAFETY: reads the calling thread's last-error value; no
        // preconditions.
        let code = unsafe { GetLastError() };
        return Err(if code == ERROR_NOT_FOUND {
            not_found(name)
        } else {
            failed(format!("CredReadW failed with error {code}"))
        });
    }
    // SAFETY: `CredReadW` succeeded, so `credential` points to a valid
    // `CREDENTIALW` whose blob is `CredentialBlobSize` readable bytes (or
    // null when the size is 0), live until `CredFree`.
    let blob: &[u8] = unsafe {
        let c = &*credential;
        match usize::try_from(c.CredentialBlobSize) {
            Ok(len) if len > 0 && !c.CredentialBlob.is_null() => {
                core::slice::from_raw_parts(c.CredentialBlob, len)
            }
            _ => &[],
        }
    };
    let text = utf16_to_utf8(blob);
    // SAFETY: `credential` came from a successful `CredReadW` and is freed
    // once; `blob` is not used after this.
    unsafe { CredFree(credential.cast::<c_void>().cast_const()) };
    text.ok_or_else(|| failed(format!("the credential {name:?} is not UTF-16 text")))
}

/// Decode a little-endian UTF-16 password to UTF-8 bytes in one buffer
/// sized up front, so no partial copy is left behind by a reallocation.
/// `None` for an odd length or an unpaired surrogate; whatever was decoded
/// by then is wiped.
fn utf16_to_utf8(blob: &[u8]) -> Option<Vec<u8>> {
    if blob.len() % 2 != 0 {
        return None;
    }
    let units = blob
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
    // Each UTF-16 unit is at most three UTF-8 bytes.
    let mut out = String::with_capacity(blob.len() / 2 * 3);
    for c in char::decode_utf16(units) {
        if let Ok(c) = c {
            out.push(c);
        } else {
            out.zeroize();
            return None;
        }
    }
    Some(out.into_bytes())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::error::Error;
    use crate::fetcher::os::OsFetch;
    use crate::fetcher::{FetchContext, KeyFetch};
    use crate::win32::{CRED_PERSIST_LOCAL_MACHINE, CredDeleteW, CredWriteW, FILETIME};

    #[test]
    fn utf16_decodes_and_refuses_bad_text() {
        let blob: Vec<u8> = "pässwörd 🔑"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(utf16_to_utf8(&blob).unwrap(), "pässwörd 🔑".as_bytes());
        assert_eq!(utf16_to_utf8(&[]).unwrap(), b"");
        assert!(utf16_to_utf8(&[0x61]).is_none());
        // A lone high surrogate.
        assert!(utf16_to_utf8(&[0x00, 0xd8]).is_none());
    }

    /// A generic credential written with `blob`, deleted on drop.
    struct Stored(Vec<u16>);

    impl Stored {
        fn new(name: &str, blob: &[u8]) -> Self {
            let mut target = wide(name);
            let mut user = wide("key-vault-test");
            let credential = CREDENTIALW {
                Flags: 0,
                Type: CRED_TYPE_GENERIC,
                TargetName: target.as_mut_ptr(),
                Comment: core::ptr::null_mut(),
                LastWritten: FILETIME {
                    dwLowDateTime: 0,
                    dwHighDateTime: 0,
                },
                CredentialBlobSize: u32::try_from(blob.len()).unwrap(),
                CredentialBlob: blob.as_ptr().cast_mut(),
                Persist: CRED_PERSIST_LOCAL_MACHINE,
                AttributeCount: 0,
                Attributes: core::ptr::null_mut(),
                TargetAlias: core::ptr::null_mut(),
                UserName: user.as_mut_ptr(),
            };
            // SAFETY: every pointer in `credential` is valid for the call;
            // the system copies what it keeps.
            let ok = unsafe { CredWriteW(&raw const credential, 0) };
            assert_ne!(ok, 0, "CredWriteW failed");
            Stored(target)
        }
    }

    impl Drop for Stored {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a NUL-terminated UTF-16 target name.
            let _ = unsafe { CredDeleteW(self.0.as_ptr(), CRED_TYPE_GENERIC, 0) };
        }
    }

    fn fetch(name: &str) -> crate::Result<Vec<u8>> {
        OsFetch::new(name)
            .unwrap()
            .fetch(&FetchContext::new("k"))
            .map(|raw| raw.expose_secret().to_vec())
    }

    /// A credential stored as Credential Manager and `cmdkey` store one
    /// (UTF-16) reads back as UTF-8, and is gone once deleted.
    #[test]
    fn a_stored_credential_is_read_as_utf8() {
        let name = format!("key-vault-test-{}", std::process::id());
        let secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let blob: Vec<u8> = secret.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let stored = Stored::new(&name, &blob);
        assert_eq!(fetch(&name).unwrap(), secret.as_bytes());
        drop(stored);
        assert!(matches!(fetch(&name), Err(Error::SecretNotFound { .. })));
    }

    /// A binary blob that is not UTF-16 is refused, not returned.
    #[test]
    fn a_credential_that_is_not_text_is_refused() {
        let name = format!("key-vault-test-binary-{}", std::process::id());
        let _stored = Stored::new(&name, &[1, 2, 3]);
        assert!(matches!(fetch(&name), Err(Error::Acquisition { .. })));
    }
}
