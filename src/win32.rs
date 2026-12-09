//! The Win32 functions, types, and constants this crate calls, declared
//! here rather than taken from a bindings crate.
//!
//! Each declaration follows the Windows SDK header it names. Only what the
//! crate uses is declared. The functions are linked from `kernel32` and
//! `advapi32`, whose import libraries ship with every Windows toolchain.

#![allow(non_camel_case_types, non_snake_case, clippy::upper_case_acronyms)]

use core::ffi::c_void;

/// `BOOL`: nonzero for success.
pub(crate) type BOOL = i32;
/// `HANDLE`.
pub(crate) type HANDLE = *mut c_void;
/// `HMODULE`.
pub(crate) type HMODULE = *mut c_void;
/// `FARPROC`: an export address, null when the export is missing.
pub(crate) type FARPROC = Option<unsafe extern "system" fn() -> isize>;

/// `ERROR_WORKING_SET_QUOTA` (winerror.h).
pub(crate) const ERROR_WORKING_SET_QUOTA: u32 = 1453;

/// `MEM_COMMIT` (winnt.h).
pub(crate) const MEM_COMMIT: u32 = 0x1000;
/// `MEM_RESERVE` (winnt.h).
pub(crate) const MEM_RESERVE: u32 = 0x2000;
/// `MEM_RELEASE` (winnt.h).
pub(crate) const MEM_RELEASE: u32 = 0x8000;
/// `PAGE_NOACCESS` (winnt.h).
pub(crate) const PAGE_NOACCESS: u32 = 0x01;
/// `PAGE_READONLY` (winnt.h).
pub(crate) const PAGE_READONLY: u32 = 0x02;
/// `PAGE_READWRITE` (winnt.h).
pub(crate) const PAGE_READWRITE: u32 = 0x04;

/// `SYSTEM_INFO` (sysinfoapi.h). The first member is a union of
/// `dwOemId` and two `WORD`s; only its size matters here.
#[repr(C)]
pub(crate) struct SYSTEM_INFO {
    pub(crate) dwOemId: u32,
    pub(crate) dwPageSize: u32,
    pub(crate) lpMinimumApplicationAddress: *mut c_void,
    pub(crate) lpMaximumApplicationAddress: *mut c_void,
    pub(crate) dwActiveProcessorMask: usize,
    pub(crate) dwNumberOfProcessors: u32,
    pub(crate) dwProcessorType: u32,
    pub(crate) dwAllocationGranularity: u32,
    pub(crate) wProcessorLevel: u16,
    pub(crate) wProcessorRevision: u16,
}

/// `MEMORY_BASIC_INFORMATION` (winnt.h). `PartitionId` exists only in
/// 64-bit builds.
#[cfg(test)]
#[repr(C)]
pub(crate) struct MEMORY_BASIC_INFORMATION {
    pub(crate) BaseAddress: *mut c_void,
    pub(crate) AllocationBase: *mut c_void,
    pub(crate) AllocationProtect: u32,
    #[cfg(target_pointer_width = "64")]
    pub(crate) PartitionId: u16,
    pub(crate) RegionSize: usize,
    pub(crate) State: u32,
    pub(crate) Protect: u32,
    pub(crate) Type: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    /// errhandlingapi.h
    pub(crate) fn GetLastError() -> u32;
    /// processthreadsapi.h
    pub(crate) fn GetCurrentProcess() -> HANDLE;
    /// memoryapi.h
    pub(crate) fn GetProcessWorkingSetSize(
        process: HANDLE,
        minimum: *mut usize,
        maximum: *mut usize,
    ) -> BOOL;
    /// memoryapi.h
    pub(crate) fn SetProcessWorkingSetSize(process: HANDLE, minimum: usize, maximum: usize)
    -> BOOL;
    /// libloaderapi.h
    pub(crate) fn GetModuleHandleW(name: *const u16) -> HMODULE;
    /// libloaderapi.h
    pub(crate) fn GetProcAddress(module: HMODULE, name: *const u8) -> FARPROC;
    /// memoryapi.h
    pub(crate) fn VirtualAlloc(
        address: *const c_void,
        size: usize,
        allocation_type: u32,
        protect: u32,
    ) -> *mut c_void;
    /// memoryapi.h
    pub(crate) fn VirtualFree(address: *mut c_void, size: usize, free_type: u32) -> BOOL;
    /// memoryapi.h
    pub(crate) fn VirtualLock(address: *const c_void, size: usize) -> BOOL;
    /// memoryapi.h
    pub(crate) fn VirtualUnlock(address: *const c_void, size: usize) -> BOOL;
    /// memoryapi.h
    pub(crate) fn VirtualProtect(
        address: *const c_void,
        size: usize,
        new_protect: u32,
        old_protect: *mut u32,
    ) -> BOOL;
    /// sysinfoapi.h
    pub(crate) fn GetSystemInfo(info: *mut SYSTEM_INFO);
    /// memoryapi.h
    #[cfg(test)]
    pub(crate) fn VirtualQuery(
        address: *const c_void,
        buffer: *mut MEMORY_BASIC_INFORMATION,
        length: usize,
    ) -> usize;
}

/// `CRED_TYPE_GENERIC` (wincred.h).
#[cfg(feature = "fetcher-os")]
pub(crate) const CRED_TYPE_GENERIC: u32 = 1;
/// `CRED_PERSIST_LOCAL_MACHINE` (wincred.h).
#[cfg(all(feature = "fetcher-os", test))]
pub(crate) const CRED_PERSIST_LOCAL_MACHINE: u32 = 2;
/// `ERROR_NOT_FOUND` (winerror.h).
#[cfg(feature = "fetcher-os")]
pub(crate) const ERROR_NOT_FOUND: u32 = 1168;

/// `FILETIME` (minwinbase.h).
#[cfg(feature = "fetcher-os")]
#[repr(C)]
pub(crate) struct FILETIME {
    pub(crate) dwLowDateTime: u32,
    pub(crate) dwHighDateTime: u32,
}

/// `CREDENTIALW` (wincred.h).
#[cfg(feature = "fetcher-os")]
#[repr(C)]
pub(crate) struct CREDENTIALW {
    pub(crate) Flags: u32,
    pub(crate) Type: u32,
    pub(crate) TargetName: *mut u16,
    pub(crate) Comment: *mut u16,
    pub(crate) LastWritten: FILETIME,
    pub(crate) CredentialBlobSize: u32,
    pub(crate) CredentialBlob: *mut u8,
    pub(crate) Persist: u32,
    pub(crate) AttributeCount: u32,
    pub(crate) Attributes: *mut c_void,
    pub(crate) TargetAlias: *mut u16,
    pub(crate) UserName: *mut u16,
}

#[cfg(feature = "fetcher-os")]
#[link(name = "advapi32")]
unsafe extern "system" {
    /// wincred.h
    pub(crate) fn CredReadW(
        target_name: *const u16,
        kind: u32,
        flags: u32,
        credential: *mut *mut CREDENTIALW,
    ) -> BOOL;
    /// wincred.h
    pub(crate) fn CredFree(buffer: *const c_void);
    /// wincred.h
    #[cfg(test)]
    pub(crate) fn CredWriteW(credential: *const CREDENTIALW, flags: u32) -> BOOL;
    /// wincred.h
    #[cfg(test)]
    pub(crate) fn CredDeleteW(target_name: *const u16, kind: u32, flags: u32) -> BOOL;
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The layouts match the SDK's sizes for this target.
    #[test]
    fn struct_sizes_match_the_sdk() {
        let ptr = core::mem::size_of::<usize>();
        let system_info = if ptr == 8 { 48 } else { 36 };
        assert_eq!(core::mem::size_of::<SYSTEM_INFO>(), system_info);
        let basic = if ptr == 8 { 48 } else { 28 };
        assert_eq!(core::mem::size_of::<MEMORY_BASIC_INFORMATION>(), basic);
        #[cfg(feature = "fetcher-os")]
        {
            let credential = if ptr == 8 { 80 } else { 52 };
            assert_eq!(core::mem::size_of::<CREDENTIALW>(), credential);
        }
    }

    #[test]
    fn page_size_is_reported() {
        // SAFETY: all-zero is a valid SYSTEM_INFO.
        let mut info: SYSTEM_INFO = unsafe { core::mem::zeroed() };
        // SAFETY: `info` is a valid out-pointer.
        unsafe { GetSystemInfo(&raw mut info) };
        assert!(info.dwPageSize >= 4096);
        assert!(info.dwAllocationGranularity >= info.dwPageSize);
    }
}
