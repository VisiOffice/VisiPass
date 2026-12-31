use std::ffi::{OsString, c_void};
use std::mem::size_of;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Security::Cryptography::{
    CERT_CONTEXT, CERT_NAME_RDN_TYPE, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_X500_NAME_STR,
    CertGetNameStringW,
};
use windows_sys::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTHelperGetProvSignerFromChain,
    WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath};

/// Who signed a file, as Authenticode verified it against the trusted roots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signer {
    /// The leaf certificate's subject, every RDN: what two files must share.
    pub subject: String,
    /// Its common name, for messages ("Microsoft Corporation").
    pub name: String,
}

/// The file's verified Authenticode signer, or nothing when it is unsigned,
/// tampered with, or signed by a certificate that does not chain to a trusted
/// root. Revocation is not checked online: an approval never waits on the network.
pub fn signer(path: &Path) -> Option<Signer> {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide.as_ptr(),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe {
        WinVerifyTrust(
            null_mut(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        )
    };
    let found = if status == 0 {
        leaf(data.hWVTStateData)
    } else {
        None
    };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        WinVerifyTrust(
            null_mut(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        )
    };
    found
}

fn leaf(state: HANDLE) -> Option<Signer> {
    let provider = unsafe { WTHelperProvDataFromStateData(state) };
    if provider.is_null() {
        return None;
    }
    let signer = unsafe { WTHelperGetProvSignerFromChain(provider, 0, 0, 0) };
    if signer.is_null() {
        return None;
    }
    let signer = unsafe { &*signer };
    if signer.csCertChain == 0 || signer.pasCertChain.is_null() {
        return None;
    }
    let cert = unsafe { (*signer.pasCertChain).pCert };
    if cert.is_null() {
        return None;
    }
    let x500 = CERT_X500_NAME_STR;
    Some(Signer {
        subject: name_of(cert, CERT_NAME_RDN_TYPE, (&x500 as *const u32).cast())?,
        name: name_of(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, null())?,
    })
}

fn name_of(cert: *const CERT_CONTEXT, kind: u32, parameter: *const c_void) -> Option<String> {
    let mut buffer = vec![0u16; 1024];
    let len = unsafe {
        CertGetNameStringW(
            cert,
            kind,
            0,
            parameter,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
        )
    };
    // The count includes the terminating NUL; 1 is an empty name.
    (len > 1).then(|| String::from_utf16_lossy(&buffer[..len as usize - 1]))
}

/// `C:\Program Files`, from the shell's known folders, not `%ProgramFiles%`.
pub fn program_files() -> Option<PathBuf> {
    let mut path: *mut u16 = null_mut();
    let result = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, null_mut(), &mut path) };
    let found = (result >= 0 && !path.is_null()).then(|| {
        let len = (0..).take_while(|&i| unsafe { *path.add(i) } != 0).count();
        PathBuf::from(OsString::from_wide(unsafe {
            std::slice::from_raw_parts(path, len)
        }))
    });
    unsafe { CoTaskMemFree(path as *const c_void) };
    found
}
