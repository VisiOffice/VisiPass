//! The local connection between `vp` (and the browser host) and visipassd.
//!
//! Unix: a socket in a 0700 directory; the daemon drops any peer whose uid is
//! not its own. Windows: a named pipe whose DACL admits only the user's SID,
//! created as the first instance (nobody can hold the name first and receive
//! the daemon's clients) and closed to remote clients; the daemon also drops
//! any client whose token is another user's, and `vp` refuses a pipe served by
//! another user's process. Either way the daemon learns the peer's process id,
//! which `procinfo` turns into who is asking.

use std::io;
use std::time::Duration;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as os;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as os;

/// Where visipassd listens: a socket path, or a pipe name (`\\.\pipe\…`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address(pub std::path::PathBuf);

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.display().fmt(f)
    }
}

/// `$VISIPASS_SOCKET`, else the platform's place for this user's daemon.
pub fn default_address() -> io::Result<Address> {
    os::default_address()
}

/// One accepted connection; read and write it with tokio's I/O traits.
pub type Connection = os::Connection;

/// The daemon's side: accepts same-user connections only.
pub struct Listener(os::Listener);

impl Listener {
    /// Fails if another daemon already serves `address`.
    pub fn bind(address: &Address) -> io::Result<Self> {
        os::Listener::bind(address).map(Self)
    }

    /// The next connection from a process of this user, with its process id
    /// (0 if the platform could not say). Other users' connections are dropped.
    pub async fn accept(&mut self) -> io::Result<(Connection, u32)> {
        self.0.accept().await
    }
}

/// `vp`'s side: a blocking connection to the daemon.
pub struct Stream(os::Stream);

impl Stream {
    /// Connects, and on Windows checks the pipe is served by this user.
    pub fn connect(address: &Address) -> io::Result<Self> {
        os::Stream::connect(address).map(Self)
    }

    pub fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.0.send(bytes)
    }

    /// One line, newline included; `TimedOut` if none arrives in `timeout`.
    pub fn read_line(&mut self, timeout: Duration) -> io::Result<String> {
        self.0.read_line(timeout)
    }
}

/// Whether something answers at `address` (a running daemon).
pub fn answers(address: &Address) -> bool {
    Stream::connect(address).is_ok()
}
