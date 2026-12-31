use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use vp_ipc::{Address, Listener, Stream};

fn address(dir: &std::path::Path) -> Address {
    #[cfg(unix)]
    return Address(dir.join("test.sock"));
    #[cfg(windows)]
    {
        let unique = dir.file_name().unwrap().to_string_lossy().into_owned();
        Address(format!(r"\\.\pipe\visipass-test-{}-{unique}", std::process::id()).into())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_line_goes_both_ways_and_the_peer_is_this_process() {
    let dir = tempfile::tempdir().unwrap();
    let address = address(dir.path());
    let mut listener = Listener::bind(&address).unwrap();
    let to = address.clone();
    let client = tokio::task::spawn_blocking(move || {
        let mut stream = Stream::connect(&to)?;
        stream.send(b"ping\n")?;
        let first = stream.read_line(Duration::from_secs(10))?;
        let second = stream.read_line(Duration::from_secs(10))?;
        std::io::Result::Ok((first, second))
    });
    let (connection, pid) = listener.accept().await.unwrap();
    assert_eq!(pid, std::process::id());
    let (read, mut write) = tokio::io::split(connection);
    let mut line = String::new();
    BufReader::new(read).read_line(&mut line).await.unwrap();
    assert_eq!(line, "ping\n");
    // Two lines in one write: the second waits for the next read_line.
    write.write_all(b"pong\nagain\n").await.unwrap();
    let (first, second) = client.await.unwrap().unwrap();
    assert_eq!((first.as_str(), second.as_str()), ("pong\n", "again\n"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_silent_daemon_times_out_instead_of_hanging() {
    let dir = tempfile::tempdir().unwrap();
    let address = address(dir.path());
    let mut listener = Listener::bind(&address).unwrap();
    let to = address.clone();
    let client = tokio::task::spawn_blocking(move || {
        let mut stream = Stream::connect(&to)?;
        stream.send(b"hello\n")?;
        stream.read_line(Duration::from_millis(300))
    });
    let (_held, _) = listener.accept().await.unwrap();
    let error = client.await.unwrap().unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_daemon_cannot_take_the_address() {
    let dir = tempfile::tempdir().unwrap();
    let address = address(dir.path());
    let _first = Listener::bind(&address).unwrap();
    assert!(Listener::bind(&address).is_err());
    assert!(vp_ipc::answers(&address));
}

#[test]
fn nothing_listening_does_not_answer() {
    let dir = tempfile::tempdir().unwrap();
    assert!(!vp_ipc::answers(&address(dir.path())));
}

#[cfg(windows)]
#[test]
fn the_default_pipe_is_named_for_this_user() {
    if std::env::var_os("VISIPASS_SOCKET").is_some() {
        return;
    }
    let address = vp_ipc::default_address().unwrap().to_string();
    assert!(address.starts_with(r"\\.\pipe\visipass-S-1-"), "{address}");
}
