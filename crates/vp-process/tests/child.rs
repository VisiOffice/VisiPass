//! Reads a real child process: the same checks on Linux, macOS and Windows.

use std::process::{Child, Command, Stdio};

/// A child that waits a while, started in `dir` with a recognisable argument.
fn sleeper(dir: &std::path::Path) -> (Child, &'static str, &'static str) {
    #[cfg(unix)]
    let (program, name, arg) = ("sleep", "sleep", "30");
    // ping waits a second between echoes; -n 31 is about 30 seconds.
    #[cfg(windows)]
    let (program, name, arg) = ("ping", "ping", "31");
    let mut command = Command::new(program);
    #[cfg(windows)]
    command.args(["-n", arg, "127.0.0.1"]);
    #[cfg(unix)]
    command.arg(arg);
    let child = command
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    (child, name, arg)
}

fn same_dir(a: &std::path::Path, b: &std::path::Path) -> bool {
    a.canonicalize().unwrap() == b.canonicalize().unwrap()
}

#[test]
fn reads_a_child_process() {
    let dir = tempfile::tempdir().unwrap();
    let (mut child, name, arg) = sleeper(dir.path());
    let pid = child.id();
    let me = vp_process::stat(std::process::id()).expect("our own stat");
    let stat = vp_process::stat(pid).expect("the child's stat");
    assert_eq!(stat.ppid, std::process::id());
    // A parent never starts after its child: the ancestry walk relies on it.
    assert!(me.start <= stat.start, "{me:?} {stat:?}");

    let comm = vp_process::comm(pid).unwrap();
    assert!(comm.eq_ignore_ascii_case(name), "{comm}");
    let exe = vp_process::exe(pid).unwrap();
    assert!(
        exe.to_ascii_lowercase().contains(name),
        "{exe} names {name}"
    );
    let argv = vp_process::argv(pid);
    assert!(argv.iter().any(|a| a == arg), "{argv:?}");
    let cwd = vp_process::cwd(pid).expect("the child's working directory");
    assert!(same_dir(&cwd, dir.path()), "{cwd:?} vs {:?}", dir.path());

    // A child shares its parent's session (CI may run in session 0).
    assert_eq!(
        vp_process::interactive(pid),
        vp_process::interactive(std::process::id())
    );

    child.kill().unwrap();
    child.wait().unwrap();
    assert!(vp_process::stat(pid).is_none_or(|s| s.start != stat.start));
}

#[test]
fn a_missing_process_reads_as_nothing() {
    // Not a pid any system hands out: above Linux's pid_max, a multiple of 4 on Windows.
    let pid = 0x7FFF_FFF0;
    assert!(vp_process::stat(pid).is_none());
    assert!(vp_process::comm(pid).is_none());
    assert!(vp_process::exe(pid).is_none());
    assert!(vp_process::argv(pid).is_empty());
    assert!(vp_process::cwd(pid).is_none());
}
