//! Daemon tests for the `Unlock` op (which the TUI's `l`-to-unlock uses): a locked daemon
//! re-unlocks with the right passphrase and refuses the wrong one.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_keep"))
}

fn setup_vault(dir: &Path) {
    let run = |args: &[&str], stdin: Option<&str>| {
        let mut c = bin();
        c.env("KEEP_HOME", dir).env("KEEP_PASSPHRASE", "pw").args(args);
        c.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
        c.stdout(Stdio::null()).stderr(Stdio::null());
        let mut ch = c.spawn().unwrap();
        if let Some(s) = stdin {
            ch.stdin.take().unwrap().write_all(s.as_bytes()).unwrap();
        }
        assert!(ch.wait().unwrap().success(), "setup {args:?} failed");
    };
    run(&["init"], None);
    run(&["add", "demo", "--env", "DEMO"], Some("value"));
}

/// Start the daemon and return (child, socket path) once it's listening.
fn start_daemon(dir: &Path) -> (Child, std::path::PathBuf) {
    let log_path = dir.join("daemon.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let log_err = log.try_clone().unwrap();
    let child = bin()
        .env("KEEP_HOME", dir)
        .env("KEEP_PASSPHRASE", "pw")
        .args(["daemon", "--ttl", "900", "--foreground"])
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err))
        .spawn()
        .unwrap();

    // Wait for the "listening on <path>" line and parse the socket path from it.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(log) = std::fs::read_to_string(&log_path) {
            if let Some(idx) = log.find("listening on ") {
                let rest = &log[idx + "listening on ".len()..];
                let path = rest.split_whitespace().next().unwrap().to_string();
                return (child, std::path::PathBuf::from(path));
            }
        }
        assert!(Instant::now() < deadline, "daemon never started listening");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Open a fresh connection (the daemon handles one request per connection), send a JSON
/// request line, and return the JSON response line.
fn send(sock: &Path, json: &str) -> String {
    let mut stream = UnixStream::connect(sock).unwrap();
    stream.write_all(json.as_bytes()).unwrap();
    stream.write_all(b"\n").unwrap();
    stream.flush().unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    line
}

fn unlocked(sock: &Path) -> bool {
    send(sock, r#"{"op":"status"}"#).contains("\"unlocked\":true")
}

#[test]
fn daemon_unlock_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    setup_vault(dir.path());
    let (mut child, sock) = start_daemon(dir.path());

    assert!(unlocked(&sock), "daemon should start unlocked");

    assert!(send(&sock, r#"{"op":"lock"}"#).contains("\"status\":\"ok\""));
    assert!(!unlocked(&sock), "should be locked after lock");

    // Wrong passphrase is refused and leaves the daemon locked.
    let bad = send(&sock, r#"{"op":"unlock","passphrase":"WRONG"}"#);
    assert!(bad.contains("\"status\":\"error\""), "wrong passphrase should error: {bad}");
    assert!(!unlocked(&sock), "still locked after a bad unlock");

    // Correct passphrase re-unlocks.
    let ok = send(&sock, r#"{"op":"unlock","passphrase":"pw"}"#);
    assert!(ok.contains("\"status\":\"ok\""), "correct passphrase should unlock: {ok}");
    assert!(unlocked(&sock), "should be unlocked again");

    child.kill().ok();
    child.wait().ok();
}
