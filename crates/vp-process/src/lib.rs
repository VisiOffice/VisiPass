//! What visipassd reads about another process, per platform: its parent and
//! start time, name, arguments, executable and working directory. Every
//! function returns nothing rather than failing when the process is gone or
//! not readable. `vp-daemon`'s procinfo decides what they mean.

pub use os::{argv, comm, cwd, exe, stat};

/// Whether `pid` runs where a person can be: on Windows, a logon session
/// (console or Remote Desktop), not session 0, where services run. Always
/// true on Unix, where the terminal ancestry alone decides.
pub fn interactive(pid: u32) -> bool {
    #[cfg(windows)]
    return os::session(pid).is_some_and(|s| s != 0);
    #[cfg(not(windows))]
    {
        let _ = pid;
        true
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    pub ppid: u32,
    /// Compared for equality, and a parent's never after its child's: clock
    /// ticks since boot on Linux, microseconds since the epoch on macOS,
    /// 100 ns intervals since 1601 on Windows.
    pub start: u64,
}

/// What we read about another process, per platform. Every function returns
/// nothing rather than failing when the process is gone or not readable.
#[cfg(target_os = "linux")]
mod os {
    use super::Stat;
    use std::path::PathBuf;

    pub fn stat(pid: u32) -> Option<Stat> {
        let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // comm may contain spaces and parentheses; the fields start after the last ')'.
        let fields: Vec<&str> = text
            .get(text.rfind(')')? + 1..)?
            .split_whitespace()
            .collect();
        Some(Stat {
            ppid: fields.get(1)?.parse().ok()?,
            start: fields.get(19)?.parse().ok()?,
        })
    }

    pub fn comm(pid: u32) -> Option<String> {
        std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .ok()
            .map(|c| c.trim().to_string())
    }

    pub fn argv(pid: u32) -> Vec<String> {
        let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        cmdline
            .split(|b| *b == 0)
            .filter(|a| !a.is_empty())
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect()
    }

    pub fn exe(pid: u32) -> Option<String> {
        std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    }

    pub fn cwd(pid: u32) -> Option<PathBuf> {
        std::fs::read_link(format!("/proc/{pid}/cwd")).ok()
    }
}

/// libproc and sysctl. They read same-user processes without extra
/// entitlements, which is all the daemon needs: it only serves its own user.
#[cfg(target_os = "macos")]
mod os {
    use super::Stat;
    use std::ffi::CStr;
    use std::mem::{MaybeUninit, size_of};
    use std::path::PathBuf;

    fn bsdinfo(pid: u32) -> Option<libc::proc_bsdinfo> {
        let pid = libc::c_int::try_from(pid).ok()?;
        let mut info = MaybeUninit::<libc::proc_bsdinfo>::zeroed();
        let size = size_of::<libc::proc_bsdinfo>() as libc::c_int;
        // SAFETY: the buffer is exactly `size` bytes and the kernel writes at most that.
        let written = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                info.as_mut_ptr().cast(),
                size,
            )
        };
        // SAFETY: a full-size write initialised the struct (and it was zeroed before).
        (written == size).then(|| unsafe { info.assume_init() })
    }

    fn c_text(chars: &[libc::c_char]) -> Option<String> {
        // SAFETY: c_char and u8 have the same size and alignment.
        let bytes: &[u8] =
            unsafe { std::slice::from_raw_parts(chars.as_ptr().cast(), chars.len()) };
        let text = CStr::from_bytes_until_nul(bytes).ok()?.to_string_lossy();
        (!text.is_empty()).then(|| text.into_owned())
    }

    pub fn stat(pid: u32) -> Option<Stat> {
        let info = bsdinfo(pid)?;
        Some(Stat {
            ppid: info.pbi_ppid,
            start: info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec,
        })
    }

    pub fn comm(pid: u32) -> Option<String> {
        // pbi_name is the longer form; pbi_comm is cut at 16 bytes.
        let info = bsdinfo(pid)?;
        c_text(&info.pbi_name).or_else(|| c_text(&info.pbi_comm))
    }

    pub fn argv(pid: u32) -> Vec<String> {
        procargs(pid).unwrap_or_default()
    }

    /// KERN_PROCARGS2 is argc (a C int), the executable path, NUL padding,
    /// then argc NUL-terminated arguments, then the environment (never read).
    fn procargs(pid: u32) -> Option<Vec<String>> {
        let mut mib = [
            libc::CTL_KERN,
            libc::KERN_PROCARGS2,
            libc::c_int::try_from(pid).ok()?,
        ];
        let mut size: libc::size_t = 0;
        // SAFETY: a null buffer asks only for the size.
        let sized = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                3,
                std::ptr::null_mut(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if sized != 0 || size == 0 {
            return None;
        }
        let mut buffer = vec![0u8; size];
        // SAFETY: the buffer is `size` bytes; the kernel updates `size` to what it wrote.
        let read = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                3,
                buffer.as_mut_ptr().cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if read != 0 {
            return None;
        }
        buffer.truncate(size);
        let argc = usize::try_from(i32::from_ne_bytes(buffer.get(..4)?.try_into().ok()?)).ok()?;
        let rest = buffer.get(4..)?;
        let path_end = rest.iter().position(|b| *b == 0)?;
        let args = rest[path_end..]
            .iter()
            .position(|b| *b != 0)
            .map_or(&[][..], |start| &rest[path_end + start..]);
        Some(
            args.split(|b| *b == 0)
                .take(argc)
                .filter(|a| !a.is_empty())
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .collect(),
        )
    }

    pub fn exe(pid: u32) -> Option<String> {
        let pid = libc::c_int::try_from(pid).ok()?;
        let mut buffer = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: the buffer is the size we pass.
        let len =
            unsafe { libc::proc_pidpath(pid, buffer.as_mut_ptr().cast(), buffer.len() as u32) };
        let len = usize::try_from(len).ok().filter(|l| *l > 0)?;
        Some(String::from_utf8_lossy(&buffer[..len]).into_owned())
    }

    pub fn cwd(pid: u32) -> Option<PathBuf> {
        let pid = libc::c_int::try_from(pid).ok()?;
        let mut info = MaybeUninit::<libc::proc_vnodepathinfo>::zeroed();
        let size = size_of::<libc::proc_vnodepathinfo>() as libc::c_int;
        // SAFETY: as in bsdinfo.
        let written = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDVNODEPATHINFO,
                0,
                info.as_mut_ptr().cast(),
                size,
            )
        };
        if written != size {
            return None;
        }
        // SAFETY: fully written above.
        let info = unsafe { info.assume_init() };
        // vip_path is a MAXPATHLEN char array, split into rows by libc.
        let path = info.pvi_cdir.vip_path.as_flattened();
        c_text(path).map(PathBuf::from)
    }
}

/// OpenProcess at PROCESS_QUERY_LIMITED_INFORMATION, which a process of the
/// same user grants without elevation; the working directory also needs
/// PROCESS_VM_READ, to read it from the process's PEB.
#[cfg(windows)]
mod os {
    use super::Stat;
    use std::ffi::c_void;
    use std::mem::{MaybeUninit, size_of};
    use std::path::PathBuf;
    use windows_sys::Wdk::System::Threading::{
        NtQueryInformationProcess, ProcessBasicInformation, ProcessCommandLineInformation,
    };
    use windows_sys::Win32::Foundation::{
        CloseHandle, FILETIME, HANDLE, LocalFree, UNICODE_STRING,
    };
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_BASIC_INFORMATION,
        PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
        QueryFullProcessImageNameW,
    };
    use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

    pub(crate) fn session(pid: u32) -> Option<u32> {
        let mut session = 0u32;
        (unsafe {
            windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId(pid, &mut session)
        } != 0)
            .then_some(session)
    }

    /// GetExitCodeProcess's answer for a process still running.
    const STILL_ACTIVE: u32 = 259;

    struct Process(HANDLE);

    impl Process {
        fn open(pid: u32, access: u32) -> Option<Self> {
            if pid == 0 {
                return None;
            }
            let handle = unsafe { OpenProcess(access, 0, pid) };
            (!handle.is_null()).then_some(Self(handle))
        }
    }

    impl Drop for Process {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    fn basic(process: &Process) -> Option<PROCESS_BASIC_INFORMATION> {
        let mut info = MaybeUninit::<PROCESS_BASIC_INFORMATION>::zeroed();
        let mut written = 0u32;
        let status = unsafe {
            NtQueryInformationProcess(
                process.0,
                ProcessBasicInformation,
                info.as_mut_ptr().cast(),
                size_of::<PROCESS_BASIC_INFORMATION>() as u32,
                &mut written,
            )
        };
        (status >= 0).then(|| unsafe { info.assume_init() })
    }

    pub fn stat(pid: u32) -> Option<Stat> {
        let process = Process::open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
        // A handle keeps an exited process's record; it is gone all the same.
        let mut code = 0u32;
        if unsafe { GetExitCodeProcess(process.0, &mut code) } == 0 || code != STILL_ACTIVE {
            return None;
        }
        let info = basic(&process)?;
        let zero = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
        if unsafe { GetProcessTimes(process.0, &mut created, &mut exited, &mut kernel, &mut user) }
            == 0
        {
            return None;
        }
        Some(Stat {
            ppid: u32::try_from(info.InheritedFromUniqueProcessId).ok()?,
            start: (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime),
        })
    }

    /// The executable's name without `.exe`: `claude`, `chrome`, `pwsh`.
    pub fn comm(pid: u32) -> Option<String> {
        let exe = exe(pid)?;
        let name = exe.rsplit(['\\', '/']).next().unwrap_or(&exe);
        let stem = match name.len().checked_sub(4) {
            Some(at) if name.is_char_boundary(at) && name[at..].eq_ignore_ascii_case(".exe") => {
                &name[..at]
            }
            _ => name,
        };
        (!stem.is_empty()).then(|| stem.to_string())
    }

    pub fn exe(pid: u32) -> Option<String> {
        let process = Process::open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
        let mut buffer = vec![0u16; 32_768];
        let mut len = buffer.len() as u32;
        if unsafe {
            QueryFullProcessImageNameW(process.0, PROCESS_NAME_WIN32, buffer.as_mut_ptr(), &mut len)
        } == 0
        {
            return None;
        }
        Some(String::from_utf16_lossy(&buffer[..len as usize]))
    }

    /// The command line, split the way the C runtime splits it.
    pub fn argv(pid: u32) -> Vec<String> {
        command_line(pid).map(|l| split(&l)).unwrap_or_default()
    }

    fn command_line(pid: u32) -> Option<Vec<u16>> {
        let process = Process::open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
        // A UNICODE_STRING followed by its characters; aligned for the header.
        let mut buffer = vec![0u64; 8 * 1024];
        for _ in 0..2 {
            let mut needed = 0u32;
            let status = unsafe {
                NtQueryInformationProcess(
                    process.0,
                    ProcessCommandLineInformation,
                    buffer.as_mut_ptr().cast(),
                    (buffer.len() * 8) as u32,
                    &mut needed,
                )
            };
            if status >= 0 {
                let text = unsafe { &*(buffer.as_ptr() as *const UNICODE_STRING) };
                if text.Buffer.is_null() {
                    return Some(Vec::new());
                }
                let chars = usize::from(text.Length) / 2;
                return Some(unsafe { std::slice::from_raw_parts(text.Buffer, chars) }.to_vec());
            }
            if needed as usize <= buffer.len() * 8 {
                return None;
            }
            buffer = vec![0u64; (needed as usize).div_ceil(8)];
        }
        None
    }

    fn split(line: &[u16]) -> Vec<String> {
        // An empty line would split into this process's own path.
        if line.iter().all(|c| *c == u16::from(b' ')) {
            return Vec::new();
        }
        let wide: Vec<u16> = line.iter().copied().chain([0]).collect();
        let mut count = 0i32;
        let args = unsafe { CommandLineToArgvW(wide.as_ptr(), &mut count) };
        if args.is_null() {
            return Vec::new();
        }
        let out = (0..usize::try_from(count).unwrap_or(0))
            .map(|i| {
                let arg = unsafe { *args.add(i) };
                let len = (0..).take_while(|&j| unsafe { *arg.add(j) } != 0).count();
                String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(arg, len) })
            })
            .collect();
        unsafe { LocalFree(args.cast()) };
        out
    }

    fn read_into(process: &Process, at: usize, into: *mut c_void, len: usize) -> Option<()> {
        let mut done = 0usize;
        let ok = unsafe { ReadProcessMemory(process.0, at as *const c_void, into, len, &mut done) };
        (ok != 0 && done == len).then_some(())
    }

    fn read<T: Copy>(process: &Process, at: usize) -> Option<T> {
        let mut value = MaybeUninit::<T>::uninit();
        read_into(process, at, value.as_mut_ptr().cast(), size_of::<T>())?;
        Some(unsafe { value.assume_init() })
    }

    /// PEB.ProcessParameters, then its CurrentDirectory.DosPath: offsets
    /// 0x20 and 0x38 on 64-bit Windows (x64 and ARM64 alike).
    #[cfg(target_pointer_width = "64")]
    pub fn cwd(pid: u32) -> Option<PathBuf> {
        let process = Process::open(pid, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ)?;
        let peb = basic(&process)?.PebBaseAddress as usize;
        if peb == 0 {
            return None;
        }
        let parameters: usize = read(&process, peb + 0x20)?;
        if parameters == 0 {
            return None;
        }
        let dos: UNICODE_STRING = read(&process, parameters + 0x38)?;
        let chars = usize::from(dos.Length) / 2;
        if chars == 0 || dos.Buffer.is_null() {
            return None;
        }
        let mut buffer = vec![0u16; chars];
        read_into(
            &process,
            dos.Buffer as usize,
            buffer.as_mut_ptr().cast(),
            chars * 2,
        )?;
        let mut path = String::from_utf16_lossy(&buffer);
        // Kept with a trailing separator, except at a drive's root (`C:\`).
        if path.len() > 3 && path.ends_with('\\') {
            path.pop();
        }
        Some(PathBuf::from(path))
    }
}
