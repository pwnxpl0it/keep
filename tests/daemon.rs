//! Daemon integration tests: the `Unlock` op (used by the TUI's `l`-to-unlock), and the
//! idle TTL re-locking the in-memory vault on its own — without waiting for a request —
//! while `status` still reports a real count once locked.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_keep"))
}

/// `init` + add one secret, in direct mode.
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

/// Start the daemon in the foreground, capturing stdout+stderr to a log file. Returns the
/// child, the socket path (parsed from the "listening on" line), and the log path.
fn start_daemon(dir: &Path, ttl: u64) -> (Child, std::path::PathBuf, std::path::PathBuf) {
    let log_path = dir.join("daemon.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let log_err = log.try_clone().unwrap();
    let child = bin()
        .env("KEEP_HOME", dir)
        .env("KEEP_PASSPHRASE", "pw")
        .args(["daemon", "--ttl", &ttl.to_string(), "--foreground"])
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err))
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(contents) = std::fs::read_to_string(&log_path) {
            if let Some(idx) = contents.find("listening on ") {
                let rest = &contents[idx + "listening on ".len()..];
                let sock = rest.split_whitespace().next().unwrap().to_string();
                return (child, std::path::PathBuf::from(sock), log_path);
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

fn status_cli(dir: &Path) -> String {
    let out = bin()
        .env("KEEP_HOME", dir)
        .env_remove("KEEP_PASSPHRASE")
        .args(["status"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).to_string()
}

#[test]
fn daemon_unlock_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    setup_vault(dir.path());
    let (mut child, sock, _log) = start_daemon(dir.path(), 900);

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

#[test]
fn vault_relocks_on_its_own_while_idle() {
    let dir = tempfile::tempdir().unwrap();
    setup_vault(dir.path());
    let (mut child, _sock, log_path) = start_daemon(dir.path(), 1);

    // Let it bind the socket, then stay completely idle past the TTL — send NO requests.
    std::thread::sleep(Duration::from_millis(500));
    std::thread::sleep(Duration::from_secs(3));

    // With a proactive reaper the vault re-locks on the timer; the log records it even
    // though nothing ever contacted the socket. (Before the fix this line only appeared
    // after the next request.)
    let log = std::fs::read_to_string(&log_path).unwrap();
    child.kill().ok();
    child.wait().ok();
    assert!(
        log.contains("re-locked"),
        "daemon did not re-lock while idle (no proactive TTL):\n{log}"
    );
}

#[test]
fn oversized_request_is_rejected_and_daemon_survives() {
    let dir = tempfile::tempdir().unwrap();
    setup_vault(dir.path());
    let (mut child, sock, _log) = start_daemon(dir.path(), 900);

    // Send a request far larger than the 1 MiB cap with no newline. The write runs in its
    // own thread so that once the daemon stops reading (and closes the connection) a
    // blocked/broken write can never deadlock the test.
    let stream = UnixStream::connect(&sock).unwrap();
    let mut wstream = stream.try_clone().unwrap();
    let writer = std::thread::spawn(move || {
        let chunk = vec![b'A'; 64 * 1024];
        for _ in 0..40 {
            // ~2.5 MiB total; stop as soon as the daemon stops draining the socket.
            if wstream.write_all(&chunk).is_err() {
                break;
            }
        }
        let _ = wstream.flush();
    });

    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut resp = String::new();
    reader.read_line(&mut resp).unwrap();
    writer.join().ok();
    assert!(
        resp.contains("\"status\":\"error\""),
        "oversized request should be refused with an error: {resp}"
    );

    // Crucially, the daemon is still alive and answers a normal request afterwards.
    assert!(unlocked(&sock), "daemon should stay responsive after an oversized request");

    child.kill().ok();
    child.wait().ok();
}

#[test]
fn status_reports_count_even_when_locked() {
    let dir = tempfile::tempdir().unwrap();
    setup_vault(dir.path());
    let (mut child, _sock, _log) = start_daemon(dir.path(), 1);
    std::thread::sleep(Duration::from_millis(500));

    // Wait for the idle re-lock, then query.
    std::thread::sleep(Duration::from_secs(3));
    let s = status_cli(dir.path());
    child.kill().ok();
    child.wait().ok();

    assert!(s.contains("locked"), "expected locked after idle:\n{s}");
    assert!(s.contains("secrets: 1"), "count should persist while locked:\n{s}");
}
