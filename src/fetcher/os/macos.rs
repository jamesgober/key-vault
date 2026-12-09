//! macOS: a generic password in the Keychain.
//!
//! The CoreFoundation and Security calls are declared here from their
//! headers (CFBase.h, CFString.h, CFData.h, CFDictionary.h, CFNumber.h,
//! SecItem.h, SecBase.h).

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
    fn SecItemCopyMatching(query: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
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
            [kSecClass, kSecAttrService, kSecReturnData, kSecMatchLimit],
            [
                kSecClassGenericPassword,
                service.0,
                kCFBooleanTrue,
                kSecMatchLimitOne,
            ],
        )
    };
    // SAFETY: `keys` and `values` are arrays of four valid CF objects that
    // outlive the call; the dictionary retains them with the standard
    // CFType callbacks, whose addresses are those of the framework's
    // statics.
    let query = Owned(unsafe {
        CFDictionaryCreate(
            core::ptr::null(),
            keys.as_ptr(),
            values.as_ptr(),
            4,
            &raw const kCFTypeDictionaryKeyCallBacks,
            &raw const kCFTypeDictionaryValueCallBacks,
        )
    });
    if query.0.is_null() {
        return Err(failed("CFDictionaryCreate failed".into()));
    }
    let mut result: CFTypeRef = core::ptr::null();
    // SAFETY: `query` is a valid dictionary and `result` a valid
    // out-pointer. On success the caller owns `result` ("Copy" rule).
    let status = unsafe { SecItemCopyMatching(query.0, &raw mut result) };
    let result = Owned(result);
    match status {
        errSecSuccess => {}
        errSecItemNotFound => return Err(not_found(name)),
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
