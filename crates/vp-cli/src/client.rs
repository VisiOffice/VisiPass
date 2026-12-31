//! Talks to visipassd, starting it if needed.

use serde_json::Value;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use vp_core::Failure;
use vp_core::ipc::{Envelope, PROTOCOL_VERSION, Request, Response};

// An approval can wait two minutes, and the backend may prompt as well;
// pairing a phone waits up to five minutes for the scan, then asks to confirm.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(600);

pub use vp_core::paths::state_dir;

/// visipassd next to this binary, else on PATH. The link resolved: on macOS
/// `vp` is linked onto PATH from inside VisiPass.app.
pub fn daemon_program() -> PathBuf {
    std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("visipassd")))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from("visipassd"))
}

fn start_daemon() -> Result<(), Failure> {
    let state = state_dir();
    let _ = std::fs::create_dir_all(&state);
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(state.join("visipassd.log"))
        .ok();
    let mut command = Command::new(daemon_program());
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(log.map(Stdio::from).unwrap_or(Stdio::null()));
    // Detach from the agent's session so the daemon outlives the shell that started it.
    unsafe {
        command.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    command
        .spawn()
        .map_err(|_| Failure::new("Could not start visipassd; is it installed next to vp?"))?;
    Ok(())
}

pub fn connect(autostart: bool) -> Result<vp_ipc::Stream, Failure> {
    let address = vp_ipc::default_address()
        .map_err(|_| Failure::new("Could not name visipassd's address"))?;
    if let Ok(stream) = vp_ipc::Stream::connect(&address) {
        return Ok(stream);
    }
    if !autostart {
        return Err(Failure::new("visipassd is not running"));
    }
    start_daemon()?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(stream) = vp_ipc::Stream::connect(&address) {
            return Ok(stream);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(Failure::new(
        "visipassd did not start; see visipassd.log in the VisiPass state directory",
    ))
}

pub fn call_with(mut stream: vp_ipc::Stream, request: Request) -> Result<Value, Failure> {
    let lost = || {
        Failure::new(
            "Lost the connection to visipassd. Do not retry a write; check with vp find first",
        )
    };
    let mut line = serde_json::to_string(&Envelope {
        version: PROTOCOL_VERSION,
        request,
        token: std::env::var("VISIPASS_TOKEN")
            .ok()
            .filter(|t| !t.is_empty())
            .map(vp_core::secret::Secret::new),
    })
    .map_err(|_| Failure::new("Could not encode the request"))?;
    line.push('\n');
    stream.send(line.as_bytes()).map_err(|_| lost())?;
    let reply = stream.read_line(RESPONSE_TIMEOUT).map_err(|_| lost())?;
    match serde_json::from_str::<Response>(&reply).map_err(|_| lost())? {
        Response::Ok { result, .. } => Ok(result),
        Response::Err { error, .. } => Err(Failure::new(error)),
    }
}

pub fn call(request: Request) -> Result<Value, Failure> {
    call_with(connect(true)?, request)
}
