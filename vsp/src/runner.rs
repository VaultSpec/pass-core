//! Running a command for `vsp run` and the MCP `run_with_secrets` tool: with extra environment, and its output passed
//! through a masker. Ctrl-C reaches the child directly (same process group); vsp ignores it and waits, then exits with
//! the child's status (128 + signal if it was killed).

use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine;

use crate::console::{R, Sink, VspError};

/// What a command that ran out of time returns, like timeout(1).
pub const TIMED_OUT: i32 = 124;

pub struct Run<'a> {
    pub command: &'a [String],
    pub environment: &'a HashMap<String, String>,
    pub cwd: &'a Path,
    /// Values to hide; None passes the output straight through (keeping a terminal).
    pub mask: Option<Vec<String>>,
    pub out: Sink,
    pub err: Sink,
    /// Whether the command may read vsp's input (not for `vsp mcp`, whose input is the client's connection).
    pub input: bool,
    pub timeout: Option<Duration>,
}

pub fn run(r: Run) -> R<i32> {
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    let program = r.command.first().ok_or_else(|| VspError::usage("Give a command after --."))?;
    let mut cmd = Command::new(program);
    cmd.args(&r.command[1..]).env_clear().envs(r.environment).current_dir(r.cwd);
    if !r.input {
        cmd.stdin(Stdio::null());
    }
    if r.mask.is_some() {
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    }
    if r.timeout.is_some() {
        // In a group of its own, so what the command starts can be ended with it.
        cmd.process_group(0);
    }
    let mut child = cmd.spawn().map_err(|e| VspError::failed(format!("Couldn't run {program}: {e}.")))?;
    // The child has started with default signal handling; vsp now lets Ctrl-C reach only it.
    // SAFETY: signal() with SIG_IGN and the previous handlers.
    let (int, quit) = unsafe { (libc::signal(libc::SIGINT, libc::SIG_IGN), libc::signal(libc::SIGQUIT, libc::SIG_IGN)) };
    let mut pumps = vec![];
    if let Some(mask) = &r.mask {
        for (stream, sink) in [(child.stdout.take().map(|s| Box::new(s) as Box<dyn Read + Send>), r.out.clone()), (child.stderr.take().map(|s| Box::new(s) as Box<dyn Read + Send>), r.err.clone())] {
            let Some(mut stream) = stream else { continue };
            let mut masker = Masker::new(mask);
            pumps.push(std::thread::spawn(move || {
                let mut buf = [0u8; 16 * 1024];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let safe = masker.feed(&buf[..n]);
                            if !safe.is_empty() {
                                sink(&safe);
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
                let rest = masker.finish();
                if !rest.is_empty() {
                    sink(&rest);
                }
            }));
        }
    }
    let pid = child.id() as i32;
    let status = match r.timeout {
        None => child.wait().ok(),
        Some(limit) => {
            let deadline = Instant::now() + limit;
            let mut status = None;
            while Instant::now() < deadline {
                match child.try_wait() {
                    Ok(Some(s)) => {
                        status = Some(s);
                        break;
                    }
                    Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                    Err(_) => break,
                }
            }
            match status {
                Some(s) => {
                    // Anything it left behind would hold the output open.
                    let left = Instant::now() + Duration::from_secs(1);
                    while pumps.iter().any(|p| !p.is_finished()) && Instant::now() < left {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    if pumps.iter().any(|p| !p.is_finished()) {
                        // SAFETY: signalling the command's own process group.
                        unsafe { libc::kill(-pid, libc::SIGKILL) };
                    }
                    Some(s)
                }
                None => {
                    // SAFETY: signalling the command's own process group.
                    unsafe { libc::kill(-pid, libc::SIGTERM) };
                    let grace = Instant::now() + Duration::from_secs(2);
                    while Instant::now() < grace && child.try_wait().ok().flatten().is_none() {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    // SAFETY: as above.
                    unsafe { libc::kill(-pid, libc::SIGKILL) };
                    let _ = child.wait();
                    for p in pumps.drain(..) {
                        let _ = p.join();
                    }
                    // SAFETY: putting back the handlers saved above.
                    unsafe {
                        libc::signal(libc::SIGINT, int);
                        libc::signal(libc::SIGQUIT, quit);
                    }
                    return Ok(TIMED_OUT);
                }
            }
        }
    };
    for p in pumps {
        let _ = p.join();
    }
    // SAFETY: putting back the handlers saved above.
    unsafe {
        libc::signal(libc::SIGINT, int);
        libc::signal(libc::SIGQUIT, quit);
    }
    let status = status.ok_or_else(|| VspError::failed(format!("Lost track of {program}.")))?;
    Ok(status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0)))
}

/// Hides secret values in a stream of output, including when a value is split across reads. Also hides the base64,
/// base64url and URL-encoded forms of each value, since programs often print those.
pub struct Masker {
    patterns: Vec<Vec<u8>>,
    first: [bool; 256],
    pending: Vec<u8>,
}

pub const REPLACEMENT: &[u8] = b"<concealed by VaultSpec>";

impl Masker {
    /// Values shorter than 3 characters aren't masked: they'd hide ordinary text.
    pub fn new(secrets: &[String]) -> Masker {
        let mut set: Vec<Vec<u8>> = vec![];
        for value in secrets.iter().filter(|v| v.chars().count() >= 3) {
            for variant in variants(value) {
                if variant.len() >= 3 && !set.contains(&variant.as_bytes().to_vec()) {
                    set.push(variant.into_bytes());
                }
            }
        }
        set.sort_by_key(|p| std::cmp::Reverse(p.len()));
        let mut first = [false; 256];
        for p in &set {
            first[p[0] as usize] = true;
        }
        Masker { patterns: set, first, pending: vec![] }
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Output that is safe to write now. Bytes that might begin a secret are held until the next call.
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<u8> {
        if self.patterns.is_empty() {
            return chunk.to_vec();
        }
        let mut buffer = std::mem::take(&mut self.pending);
        buffer.extend_from_slice(chunk);
        self.scan(&buffer, false)
    }

    /// Whatever was held back, masked, at the end of the stream.
    pub fn finish(&mut self) -> Vec<u8> {
        let buffer = std::mem::take(&mut self.pending);
        self.scan(&buffer, true)
    }

    fn scan(&mut self, buffer: &[u8], last: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(buffer.len());
        let mut i = 0;
        'scan: while i < buffer.len() {
            if self.first[buffer[i] as usize] {
                for p in &self.patterns {
                    let available = buffer.len() - i;
                    if available >= p.len() {
                        if &buffer[i..i + p.len()] == p.as_slice() {
                            out.extend_from_slice(REPLACEMENT);
                            i += p.len();
                            continue 'scan;
                        }
                    } else if !last && buffer[i..] == p[..available] {
                        // Could be the start of a secret that continues in the next read.
                        self.pending = buffer[i..].to_vec();
                        break 'scan;
                    }
                }
            }
            out.push(buffer[i]);
            i += 1;
        }
        out
    }
}

pub fn variants(value: &str) -> Vec<String> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
    let percent: String = value
        .bytes()
        .map(|b| if b.is_ascii_alphanumeric() { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect();
    vec![value.to_string(), STANDARD.encode(value), STANDARD_NO_PAD.encode(value), URL_SAFE_NO_PAD.encode(value), percent]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_across_reads_and_encodings() {
        let mut m = Masker::new(&["s3cret-value".into(), "ab".into()]);
        let mut out = m.feed(b"token=s3cr");
        out.extend(m.feed(b"et-value ok ab"));
        out.extend(m.finish());
        assert_eq!(String::from_utf8(out).unwrap(), "token=<concealed by VaultSpec> ok ab");
        let mut m = Masker::new(&["s3cret-value".into()]);
        let encoded = base64::engine::general_purpose::STANDARD.encode("s3cret-value");
        let mut out = m.feed(format!("{encoded} s3cret%2Dvalue s3cr").as_bytes());
        out.extend(m.finish());
        assert_eq!(String::from_utf8(out).unwrap(), "<concealed by VaultSpec> <concealed by VaultSpec> s3cr");
    }
}
