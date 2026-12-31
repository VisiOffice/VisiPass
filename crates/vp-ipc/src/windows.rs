use crate::Address;
use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::time::Duration;
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_PIPE_BUSY, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    EqualSid, GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
    TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

pub type Connection = NamedPipeServer;

/// A process token's TOKEN_USER, in a buffer aligned for it.
struct TokenUserBuffer(Vec<u64>);

impl TokenUserBuffer {
    fn sid(&self) -> *mut c_void {
        unsafe { (*(self.0.as_ptr() as *const TOKEN_USER)).User.Sid }
    }
}

fn user_of(process: HANDLE) -> io::Result<TokenUserBuffer> {
    let mut token: HANDLE = null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut needed = 0u32;
    unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed) };
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8).max(1)];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            (buffer.len() * 8) as u32,
            &mut needed,
        )
    };
    let error = io::Error::last_os_error();
    unsafe { CloseHandle(token) };
    if ok == 0 {
        return Err(error);
    }
    Ok(TokenUserBuffer(buffer))
}

fn current_user() -> io::Result<TokenUserBuffer> {
    user_of(unsafe { GetCurrentProcess() })
}

/// Whether process `pid` runs as this process's user. False when unsure.
fn same_user(pid: u32) -> bool {
    let Ok(ours) = current_user() else {
        return false;
    };
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return false;
    }
    let theirs = user_of(process);
    unsafe { CloseHandle(process) };
    match theirs {
        Ok(theirs) => (unsafe { EqualSid(ours.sid(), theirs.sid()) }) != 0,
        Err(_) => false,
    }
}

/// This user's SID as text, `S-1-5-21-…`.
fn sid_string() -> io::Result<String> {
    let user = current_user()?;
    let mut text: *mut u16 = null_mut();
    if unsafe { ConvertSidToStringSidW(user.sid(), &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let len = (0..).take_while(|&i| unsafe { *text.add(i) } != 0).count();
    let sid = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
    unsafe { LocalFree(text.cast()) };
    Ok(sid)
}

pub fn default_address() -> io::Result<Address> {
    if let Some(set) = std::env::var_os("VISIPASS_SOCKET").filter(|v| !v.is_empty()) {
        return Ok(Address(PathBuf::from(set)));
    }
    Ok(Address(PathBuf::from(format!(
        r"\\.\pipe\visipass-{}",
        sid_string()?
    ))))
}

/// A security descriptor whose protected DACL grants this user alone.
struct OwnerOnly(PSECURITY_DESCRIPTOR);

// The descriptor is read-only after creation and freed once, on drop.
unsafe impl Send for OwnerOnly {}
unsafe impl Sync for OwnerOnly {}

impl OwnerOnly {
    fn new() -> io::Result<Self> {
        let sddl = format!("D:P(A;;GA;;;{})", sid_string()?);
        let wide: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }
}

impl Drop for OwnerOnly {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

pub struct Listener {
    name: PathBuf,
    descriptor: OwnerOnly,
    next: NamedPipeServer,
}

fn instance(name: &Path, descriptor: &OwnerOnly, first: bool) -> io::Result<NamedPipeServer> {
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(
                name,
                (&mut attributes as *mut SECURITY_ATTRIBUTES).cast(),
            )
    }
}

impl Listener {
    pub fn bind(address: &Address) -> io::Result<Self> {
        let descriptor = OwnerOnly::new()?;
        // The first instance: fails if any process already holds the name.
        let next = instance(&address.0, &descriptor, true)?;
        Ok(Self {
            name: address.0.clone(),
            descriptor,
            next,
        })
    }

    pub async fn accept(&mut self) -> io::Result<(Connection, u32)> {
        loop {
            if let Err(e) = self.next.connect().await {
                self.next = instance(&self.name, &self.descriptor, false)?;
                return Err(e);
            }
            let fresh = instance(&self.name, &self.descriptor, false)?;
            let connected = std::mem::replace(&mut self.next, fresh);
            let mut pid = 0u32;
            let known = unsafe {
                GetNamedPipeClientProcessId(connected.as_raw_handle() as HANDLE, &mut pid)
            } != 0;
            // The DACL admits only this user; check the client's token anyway.
            if known && same_user(pid) {
                return Ok((connected, pid));
            }
        }
    }
}

pub struct Stream {
    file: std::fs::File,
    pending: Vec<u8>,
}

impl Stream {
    pub fn connect(address: &Address) -> io::Result<Self> {
        let mut tries = 0;
        let file = loop {
            // Identification only: the daemon may learn who we are, never act as us.
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .security_qos_flags(SECURITY_IDENTIFICATION)
                .open(&address.0)
            {
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && tries < 100 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(20));
                }
                other => break other?,
            }
        };
        let mut pid = 0u32;
        let known =
            unsafe { GetNamedPipeServerProcessId(file.as_raw_handle() as HANDLE, &mut pid) } != 0;
        if !(known && same_user(pid)) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the VisiPass pipe is served by another user",
            ));
        }
        Ok(Self {
            file,
            pending: Vec::new(),
        })
    }

    pub fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.file.write_all(bytes)
    }

    pub fn read_line(&mut self, timeout: Duration) -> io::Result<String> {
        // A pipe handle has no read timeout: read on a thread and stop waiting.
        let mut file = self.file.try_clone()?;
        let mut pending = std::mem::take(&mut self.pending);
        let (send, receive) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let result = (|| {
                let mut chunk = [0u8; 8192];
                loop {
                    if let Some(at) = pending.iter().position(|&b| b == b'\n') {
                        let rest = pending.split_off(at + 1);
                        return Ok((pending, rest));
                    }
                    let n = file.read(&mut chunk)?;
                    if n == 0 {
                        return Ok((pending, Vec::new()));
                    }
                    pending.extend_from_slice(&chunk[..n]);
                }
            })();
            let _ = send.send(result);
        });
        match receive.recv_timeout(timeout) {
            Ok(Ok((line, rest))) => {
                self.pending = rest;
                String::from_utf8(line).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
            }
            Ok(Err(e)) => Err(e),
            Err(_) => Err(io::Error::from(io::ErrorKind::TimedOut)),
        }
    }
}
