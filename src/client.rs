//! Client side: talk to the daemon over the unix socket if it is up.

use crate::protocol::{Request, Response};
use anyhow::{Context, Result};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

/// Send one request to the daemon. Returns `Ok(None)` if no daemon is listening,
/// `Ok(Some(resp))` on a reply, `Err` on a protocol/IO failure once connected.
pub fn query(socket: &Path, req: &Request) -> Result<Option<Response>> {
    let stream = match UnixStream::connect(socket) {
        Ok(s) => s,
        Err(e) if is_absent(&e) => return Ok(None),
        Err(e) => return Err(e).context("connecting to keep daemon"),
    };
    let mut writer = stream.try_clone().context("cloning socket")?;
    let line = serde_json::to_string(req).context("serializing request")?;
    writer
        .write_all(line.as_bytes())
        .and_then(|_| writer.write_all(b"\n"))
        .context("sending request")?;
    writer.flush().ok();

    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).context("reading response")?;
    if resp_line.trim().is_empty() {
        anyhow::bail!("daemon closed connection without responding");
    }
    let resp: Response = serde_json::from_str(resp_line.trim())
        .context("parsing daemon response")?;
    Ok(Some(resp))
}

fn is_absent(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(e.kind(), NotFound | ConnectionRefused)
}
