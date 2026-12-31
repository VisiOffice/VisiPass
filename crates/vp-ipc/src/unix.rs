use crate::Address;
use std::io::{self, BufRead, BufReader, Write};
use std::time::Duration;

pub type Connection = tokio::net::UnixStream;

pub fn default_address() -> io::Result<Address> {
    Ok(Address(vp_core::paths::socket()))
}

pub struct Listener(tokio::net::UnixListener);

impl Listener {
    pub fn bind(address: &Address) -> io::Result<Self> {
        tokio::net::UnixListener::bind(&address.0).map(Self)
    }

    pub async fn accept(&mut self) -> io::Result<(Connection, u32)> {
        loop {
            let (stream, _) = self.0.accept().await?;
            let Ok(credentials) = stream.peer_cred() else {
                continue;
            };
            // Same user only; the socket's directory is 0700 as well.
            if credentials.uid() != unsafe { libc::getuid() } {
                continue;
            }
            let pid = credentials
                .pid()
                .and_then(|p| u32::try_from(p).ok())
                .unwrap_or(0);
            return Ok((stream, pid));
        }
    }
}

pub struct Stream(BufReader<std::os::unix::net::UnixStream>);

impl Stream {
    pub fn connect(address: &Address) -> io::Result<Self> {
        std::os::unix::net::UnixStream::connect(&address.0).map(|s| Self(BufReader::new(s)))
    }

    pub fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.0.get_mut().write_all(bytes)
    }

    pub fn read_line(&mut self, timeout: Duration) -> io::Result<String> {
        self.0.get_ref().set_read_timeout(Some(timeout))?;
        let mut line = String::new();
        match self.0.read_line(&mut line) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                Err(io::Error::from(io::ErrorKind::TimedOut))
            }
            other => other.map(|_| line),
        }
    }
}
