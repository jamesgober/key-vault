//! macOS: a generic password in the Keychain.
//!
//! The CoreFoundation and Security calls are declared here from their
//! headers (CFBase.h, CFString.h, CFData.h, CFDictionary.h, CFNumber.h,
//! SecItem.h, SecBase.h, SecKeychain.h).
//!
//! A read never shows a prompt. The Keychain asks before a program reads
//! an item it is not trusted for (one another program stored, such as the
//! `security` tool), and before it unlocks a locked keychain; a service
//! with no one at the screen would wait for that answer forever. The read
//! turns user interaction off for its one `SecItemCopyMatching` call
//! (`SecKeychainSetUserInteractionAllowed`, the only switch that covers
//! the file-based keychain's prompts) and asks with
//! `kSecUseAuthenticationUI` set to fail, so a read that needs an answer
//! fails at once with `errSecInteractionNotAllowed`. Both calls are
//! deprecated by Apple and still work; the replacement it names, a
//! `LocalAuthentication` context, covers only the data-protection keychain,
//! which this query does not search.

#![allow(non_upper_case_globals, non_camel_case_types)]

use alloc::format;
use alloc::vec::Vec;
use core::ffi::c_void;

use super::{failed, not_found};
use crate::Result;

type CFTypeRef = *const c_void;
type CFStringRef = *const c_void;
type CFDictionaryRef = *const c_void;
type CFDataRef = *const c_void;
type CFAllocatorRef = *const c_void;
type CFIndex = isize;
type OSStatus = i32;

/// `kCFStringEncodingUTF8` (CFString.h).
const kCFStringEncodingUTF8: u32 = 0x0800_0100;
/// `errSecSuccess` (SecBase.h).
const errSecSuccess: OSStatus = 0;
/// `errSecItemNotFound` (SecBase.h).
const errSecItemNotFound: OSStatus = -25300;
/// `errSecInteractionNotAllowed` (SecBase.h): the read needs an answer
/// from someone at the screen, and prompts are off.
const errSecInteractionNotAllowed: OSStatus = -25308;
/// `errSecAuthFailed` (SecBase.h).
const errSecAuthFailed: OSStatus = -25293;

/// `CFDictionaryKeyCallBacks` and `CFDictionaryValueCallBacks`: only their
/// addresses are passed.
#[repr(C)]
struct CallBacks {
    _opaque: [u8; 0],
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFTypeDictionaryKeyCallBacks: CallBacks;
    static kCFTypeDictionaryValueCallBacks: CallBacks;
    static kCFBooleanTrue: CFTypeRef;
    fn CFStringCreateWithBytes(
        alloc: CFAllocatorRef,
        bytes: *const u8,
        len: CFIndex,
        encoding: u32,
        external: u8,
    ) -> CFStringRef;
    fn CFDictionaryCreate(
        alloc: CFAllocatorRef,
        keys: *const CFTypeRef,
        values: *const CFTypeRef,
        count: CFIndex,
        key_callbacks: *const CallBacks,
        value_callbacks: *const CallBacks,
    ) -> CFDictionaryRef;
    fn CFGetTypeID(cf: CFTypeRef) -> usize;
    fn CFDataGetTypeID() -> usize;
    fn CFDataGetLength(data: CFDataRef) -> CFIndex;
    fn CFDataGetBytePtr(data: CFDataRef) -> *const u8;
    fn CFRelease(cf: CFTypeRef);
}

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecClass: CFStringRef;
    static kSecClassGenericPassword: CFStringRef;
    static kSecAttrService: CFStringRef;
    static kSecReturnData: CFStringRef;
    static kSecMatchLimit: CFStringRef;
    static kSecMatchLimitOne: CFStringRef;
    static kSecUseAuthenticationUI: CFStringRef;
    static kSecUseAuthenticationUIFail: CFStringRef;
    fn SecItemCopyMatching(query: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
    fn SecKeychainGetUserInteractionAllowed(state: *mut u8) -> OSStatus;
    fn SecKeychainSetUserInteractionAllowed(state: u8) -> OSStatus;
}

/// Serialises the reads: user interaction is a switch for the whole
/// process, so two reads at once must not restore it out of order.
static NO_PROMPT: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// User interaction off until drop, then back to what it was.
struct PromptsOff {
    was: u8,
}

impl PromptsOff {
    fn new() -> Result<Self> {
        let mut was = 0u8;
        // SAFETY: `was` is a valid out-pointer for a `Boolean`.
        let status = unsafe { SecKeychainGetUserInteractionAllowed(&raw mut was) };
        if status != errSecSuccess {
            return Err(failed(format!(
                "SecKeychainGetUserInteractionAllowed failed with status {status}"
            )));
        }
        // SAFETY: a plain call with a `Boolean`.
        let status = unsafe { SecKeychainSetUserInteractionAllowed(0) };
        if status != errSecSuccess {
            return Err(failed(format!(
                "SecKeychainSetUserInteractionAllowed failed with status {status}"
            )));
        }
        Ok(PromptsOff { was })
    }
}

impl Drop for PromptsOff {
    fn drop(&mut self) {
        if self.was != 0 {
            // SAFETY: a plain call with a `Boolean`. A failure leaves
            // prompts off, the safe side.
            let _ = unsafe { SecKeychainSetUserInteractionAllowed(self.was) };
        }
    }
}

/// A CoreFoundation object released on drop.
struct Owned(CFTypeRef);

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an object this module created or was
            // handed by a "Copy"/"Create" call, released exactly once.
            unsafe { CFRelease(self.0) };
        }
    }
}

/// `text` as a `CFString`.
fn cf_string(text: &str) -> Result<Owned> {
    let len = CFIndex::try_from(text.len()).map_err(|_| failed("name too long".into()))?;
    // SAFETY: `text` is valid UTF-8 of `len` bytes; the string copies it
    // (`external` is false). A null allocator means the default one.
    let s = unsafe {
        CFStringCreateWithBytes(
            core::ptr::null(),
            text.as_ptr(),
            len,
            kCFStringEncodingUTF8,
            0,
        )
    };
    if s.is_null() {
        return Err(failed("CFStringCreateWithBytes failed".into()));
    }
    Ok(Owned(s))
}

/// The password of the first generic password whose service is `name`.
pub(super) fn read(name: &str) -> Result<Vec<u8>> {
    let service = cf_string(name)?;
    // SAFETY: the `kSec*` and `kCFBooleanTrue` statics are constant
    // objects the frameworks initialise before any code runs; reading them
    // copies a pointer.
    let (keys, values) = unsafe {
        (
            [
                kSecClass,
                kSecAttrService,
                kSecReturnData,
                kSecMatchLimit,
                kSecUseAuthenticationUI,
            ],
            [
                kSecClassGenericPassword,
                service.0,
                kCFBooleanTrue,
                kSecMatchLimitOne,
                kSecUseAuthenticationUIFail,
            ],
        )
    };
    // SAFETY: `keys` and `values` are arrays of five valid CF objects that
    // outlive the call; the dictionary retains them with the standard
    // CFType callbacks, whose addresses are those of the framework's
    // statics.
    let query = Owned(unsafe {
        CFDictionaryCreate(
            core::ptr::null(),
            keys.as_ptr(),
            values.as_ptr(),
            5,
            &raw const kCFTypeDictionaryKeyCallBacks,
            &raw const kCFTypeDictionaryValueCallBacks,
        )
    });
    if query.0.is_null() {
        return Err(failed("CFDictionaryCreate failed".into()));
    }
    let mut result: CFTypeRef = core::ptr::null();
    let status = {
        let _one = NO_PROMPT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _off = PromptsOff::new()?;
        // SAFETY: `query` is a valid dictionary and `result` a valid
        // out-pointer. On success the caller owns `result` ("Copy" rule).
        unsafe { SecItemCopyMatching(query.0, &raw mut result) }
    };
    let result = Owned(result);
    match status {
        errSecSuccess => {}
        errSecItemNotFound => return Err(not_found(name)),
        errSecInteractionNotAllowed | errSecAuthFailed => {
            return Err(failed(format!(
                "the Keychain needs someone to approve this program's read (status \
                 {status}), and a read never prompts: allow the program for the item \
                 once where someone can answer (Always Allow), or unlock the keychain"
            )));
        }
        code => {
            return Err(failed(format!(
                "SecItemCopyMatching failed with status {code}"
            )));
        }
    }
    // SAFETY: `result.0` is a valid CF object (status was success).
    let is_data = !result.0.is_null() && unsafe { CFGetTypeID(result.0) == CFDataGetTypeID() };
    if !is_data {
        return Err(failed("the Keychain returned no password data".into()));
    }
    // SAFETY: `result.0` is a `CFData`; its byte pointer is valid for its
    // length until it is released, which happens after the copy.
    let bytes = unsafe {
        let len = usize::try_from(CFDataGetLength(result.0)).unwrap_or(0);
        let ptr = CFDataGetBytePtr(result.0);
        if len == 0 || ptr.is_null() {
            Vec::new()
        } else {
            core::slice::from_raw_parts(ptr, len).to_vec()
        }
    };
    Ok(bytes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::error::Error;
    use crate::fetcher::os::OsFetch;
    use crate::fetcher::{FetchContext, KeyFetch};

    unsafe extern "C" {
        static kSecValueData: CFStringRef;
        static kSecAttrAccount: CFStringRef;
        fn CFDataCreate(alloc: CFAllocatorRef, bytes: *const u8, len: CFIndex) -> CFDataRef;
        fn SecItemAdd(attributes: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
        fn SecItemDelete(query: CFDictionaryRef) -> OSStatus;
    }

    /// A dictionary of `pairs`.
    fn dict(pairs: &[(CFTypeRef, CFTypeRef)]) -> Owned {
        let keys: Vec<CFTypeRef> = pairs.iter().map(|p| p.0).collect();
        let values: Vec<CFTypeRef> = pairs.iter().map(|p| p.1).collect();
        // SAFETY: as in `read`.
        Owned(unsafe {
            CFDictionaryCreate(
                core::ptr::null(),
                keys.as_ptr(),
                values.as_ptr(),
                CFIndex::try_from(pairs.len()).unwrap(),
                &raw const kCFTypeDictionaryKeyCallBacks,
                &raw const kCFTypeDictionaryValueCallBacks,
            )
        })
    }

    /// A generic password stored by this test, deleted on drop.
    struct Stored(Owned);

    impl Stored {
        fn new(service: &str, secret: &[u8]) -> Self {
            let name = cf_string(service).unwrap();
            let account = cf_string("key-vault-test").unwrap();
            // SAFETY: `secret` is valid for its length; the data copies it.
            let data = Owned(unsafe {
                CFDataCreate(
                    core::ptr::null(),
                    secret.as_ptr(),
                    CFIndex::try_from(secret.len()).unwrap(),
                )
            });
            // SAFETY: reading framework constants, as in `read`.
            let (class, generic, attr_service, attr_account, value) = unsafe {
                (
                    kSecClass,
                    kSecClassGenericPassword,
                    kSecAttrService,
                    kSecAttrAccount,
                    kSecValueData,
                )
            };
            let add = dict(&[
                (class, generic),
                (attr_service, name.0),
                (attr_account, account.0),
                (value, data.0),
            ]);
            // SAFETY: `add` is a valid dictionary; no result is asked for.
            let status = unsafe { SecItemAdd(add.0, core::ptr::null_mut()) };
            assert_eq!(status, errSecSuccess, "SecItemAdd failed");
            Stored(dict(&[(class, generic), (attr_service, name.0)]))
        }
    }

    impl Drop for Stored {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a valid query dictionary.
            let _ = unsafe { SecItemDelete((self.0).0) };
        }
    }

    fn fetch(name: &str) -> crate::Result<Vec<u8>> {
        OsFetch::new(name)
            .unwrap()
            .fetch(&FetchContext::new("k"))
            .map(|raw| raw.expose_secret().to_vec())
    }

    /// An item the `security` tool stores trusts only that tool, so a read
    /// from this program needs someone to approve it. The read is refused
    /// at once: it never waits for a prompt no one can answer.
    #[test]
    #[allow(clippy::print_stderr)]
    fn an_item_needing_approval_is_refused_without_a_prompt() {
        use std::process::Command;
        use std::time::Duration;

        struct Remove(String);
        impl Drop for Remove {
            fn drop(&mut self) {
                let _ = Command::new("security")
                    .args(["delete-generic-password", "-s", &self.0])
                    .output();
            }
        }

        let name = format!("key-vault-test-approval-{}", std::process::id());
        let added = Command::new("security")
            .args([
                "add-generic-password",
                "-s",
                &name,
                "-a",
                "key-vault-test",
                "-w",
                "not-for-this-program",
            ])
            .output()
            .unwrap();
        assert!(added.status.success(), "security could not store {name}");
        let _remove = Remove(name.clone());

        let (tx, rx) = std::sync::mpsc::channel();
        let asked = name.clone();
        // Not joined: a read that waits is reported below instead.
        let _reader = std::thread::spawn(move || {
            let _ = tx.send(fetch(&asked).map(|_| ()));
        });
        let Ok(got) = rx.recv_timeout(Duration::from_secs(60)) else {
            // The read is waiting for a prompt and holds the read lock;
            // end the run rather than let the other tests wait on it.
            eprintln!("the Keychain read of {name} waited for a prompt for a minute");
            std::process::exit(101);
        };
        match got {
            Err(Error::Acquisition { reason, .. }) => {
                eprintln!("refused at once: {reason}");
            }
            other => panic!("a read that needs approval returned {other:?}"),
        }
    }

    /// An item created here reads back as stored, and is not found once
    /// deleted.
    #[test]
    fn a_stored_password_is_read() {
        let name = format!("key-vault-test-{}", std::process::id());
        let secret = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let stored = Stored::new(&name, secret);
        assert_eq!(fetch(&name).unwrap(), secret);
        drop(stored);
        assert!(matches!(fetch(&name), Err(Error::SecretNotFound { .. })));
    }
}
