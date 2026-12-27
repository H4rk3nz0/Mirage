//! Bounded desktop activity history and the two client output pipes.

use super::InstanceId;
use std::collections::VecDeque;
use std::io::Read;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

const LOG_CAP: usize = 500;
const LOG_LINE_BYTES: usize = 2048;
const LOG_TRUNCATED: &str = " [truncated]";

#[derive(Default)]
struct Log {
    owner: Option<InstanceId>,
    lines: VecDeque<String>,
    readers: Vec<JoinHandle<()>>,
}

impl Log {
    fn push(&mut self, line: String) {
        self.lines.push_back(line);
        if self.lines.len() > LOG_CAP {
            self.lines.pop_front();
        }
    }
}

#[derive(Default)]
pub(super) struct Activity(Mutex<Log>);

impl Activity {
    pub fn attach(
        self: &Arc<Self>,
        instance: InstanceId,
        stdout: Option<impl Read + Send + 'static>,
        stderr: Option<impl Read + Send + 'static>,
    ) {
        let mut log = self.0.lock().expect("activity lock");
        log.owner = Some(instance);
        if let Some(out) = stdout {
            log.readers.push(self.reader(instance, out));
        }
        if let Some(err) = stderr {
            log.readers.push(self.reader(instance, err));
        }
    }

    pub fn retire(&self) {
        self.0.lock().expect("activity lock").owner = None;
    }

    pub fn reader(
        self: &Arc<Self>,
        instance: InstanceId,
        pipe: impl Read + Send + 'static,
    ) -> JoinHandle<()> {
        let activity = Arc::downgrade(self);
        thread::spawn(move || {
            let publish = |line| {
                if let Some(activity) = activity.upgrade() {
                    // Test ownership and append under the same lock as attach.
                    let mut log = activity.0.lock().expect("activity lock");
                    if log.owner == Some(instance) {
                        log.push(line);
                    }
                }
            };
            if drain_log(std::io::BufReader::new(pipe), publish).is_err() {
                publish("WARN Could not read more output from the client.".into());
            }
        })
    }

    // The poller joins completed threads outside the lock. A pipe waiting
    // for EOF must never stall the UI or hold up another reader.
    pub fn collect_finished(&self) -> usize {
        let mut joined = 0;
        loop {
            let handle = {
                let mut log = self.0.lock().expect("activity lock");
                let Some(i) = log.readers.iter().position(JoinHandle::is_finished) else {
                    return joined;
                };
                log.readers.swap_remove(i)
            };
            if handle.join().is_ok() {
                joined += 1;
            }
        }
    }

    pub fn clear(&self) {
        self.0.lock().expect("activity lock").lines.clear();
    }

    pub fn text(&self, warnings_only: bool) -> String {
        self.0
            .lock()
            .expect("activity lock")
            .lines
            .iter()
            .rev()
            .filter(|line| {
                !warnings_only
                    || line.contains("WARN")
                    || line.contains("ERROR")
                    || line.starts_with("fatal")
            })
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[cfg(test)]
    pub fn push(&self, line: String) {
        self.0.lock().unwrap().push(line);
    }

    #[cfg(test)]
    pub fn contains(&self, line: &str) -> bool {
        self.0
            .lock()
            .unwrap()
            .lines
            .iter()
            .any(|entry| entry == line)
    }

    #[cfg(test)]
    pub fn readers_idle(&self) -> bool {
        self.0.lock().unwrap().readers.is_empty()
    }
}

// Keep draining a noisy child even if it emits malformed bytes or a very long
// line. Read two extra bytes to recognize CRLF exactly at the size limit.
fn drain_log(
    mut reader: impl std::io::BufRead,
    mut publish: impl FnMut(String),
) -> std::io::Result<()> {
    use std::io::{BufRead, Read};

    let mut raw = Vec::with_capacity(LOG_LINE_BYTES + 2);
    loop {
        raw.clear();
        let mut bounded = reader.by_ref().take((LOG_LINE_BYTES + 2) as u64);
        if bounded.read_until(b'\n', &mut raw)? == 0 {
            return Ok(());
        }
        if raw.last() == Some(&b'\n') {
            raw.pop();
            if raw.last() == Some(&b'\r') {
                raw.pop();
            }
        } else if raw.len() > LOG_LINE_BYTES {
            reader.skip_until(b'\n')?;
        }
        let truncated = raw.len() > LOG_LINE_BYTES;
        raw.truncate(LOG_LINE_BYTES);
        let mut line = clean_log_line(&String::from_utf8_lossy(&raw));
        if truncated || line.len() > LOG_LINE_BYTES {
            let mut end = line.len().min(LOG_LINE_BYTES - LOG_TRUNCATED.len());
            while !line.is_char_boundary(end) {
                end -= 1;
            }
            line.truncate(end);
            line.push_str(LOG_TRUNCATED);
        }
        if !line.is_empty() {
            publish(line);
        }
    }
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.next_if_eq(&'[').is_none() {
                continue;
            }
        } else if c != '\u{9b}' {
            out.push(c);
            continue;
        }
        // CSI parameters and intermediates precede one final byte.
        while chars.next_if(|n| (' '..='?').contains(n)).is_some() {}
        chars.next_if(|n| ('@'..='~').contains(n));
    }
    out
}

// Only shorten the tracing prefix. A colon in a plain diagnostic is part
// of its message, for example "could not open file: permission denied".
fn clean_log_line(raw: &str) -> String {
    let plain = strip_ansi(raw);
    let text = plain.trim();
    let (time, rest) = timestamp(text).unwrap_or(("", text));
    let line = match rest.split_once(": ") {
        Some((prefix, message)) if !message.is_empty() => {
            let mut fields = prefix.split_whitespace();
            match (fields.next(), fields.next(), fields.next()) {
                (Some(level @ ("TRACE" | "DEBUG" | "INFO" | "WARN" | "ERROR")), Some(_), None) => {
                    format!("{level} {message}")
                }
                _ => rest.to_owned(),
            }
        }
        _ => rest.to_owned(),
    };
    if time.is_empty() {
        line
    } else {
        format!("{time} {line}")
    }
}

fn timestamp(text: &str) -> Option<(&str, &str)> {
    let (stamp, rest) = text.split_once('Z')?;
    let base = stamp.get(..19)?;
    if !base
        .bytes()
        .zip(b"0000-00-00T00:00:00")
        .all(|(c, &expected)| {
            if expected == b'0' {
                c.is_ascii_digit()
            } else {
                c == expected
            }
        })
    {
        return None;
    }
    let fraction = &stamp[19..];
    if !fraction.is_empty() {
        let digits = fraction.strip_prefix('.')?;
        if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
    }
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    Some((&base[11..], rest.trim_start()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_tracing_prefixes_are_shortened() {
        assert_eq!(
            clean_log_line("2026-07-13T14:56:33.5Z  WARN mirage_client: copy ended"),
            "14:56:33 WARN copy ended"
        );
        for line in [
            "could not open file: permission denied",
            "WARN could not open file: permission denied",
            "fatal: missing file",
            "Testing a long name Z: failed",
            "2026-07-13T14:56:33.badZ bad time",
        ] {
            assert_eq!(clean_log_line(line), line);
        }
    }

    #[test]
    fn console_controls_do_not_hide_following_text() {
        assert_eq!(
            strip_ansi("\x1b[31mred\x1b[0m \u{9b}38;5;42mgreen"),
            "red green"
        );
        assert_eq!(strip_ansi("before\x1b[1~after\x1b"), "beforeafter");
        assert_eq!(strip_ansi("before\x1bafter"), "beforeafter");
    }

    #[test]
    fn history_evicts_the_oldest_entry_and_clear_keeps_the_reader_owner() {
        let history = Arc::new(Activity::default());
        let owner = InstanceId::generate().unwrap();
        history.0.lock().unwrap().owner = Some(owner);
        for n in 0..=LOG_CAP {
            history.push(format!("line {n}"));
        }
        let text = history.text(false);
        assert_eq!(text.lines().count(), LOG_CAP);
        assert_eq!(text.lines().next(), Some("line 500"));
        assert_eq!(text.lines().last(), Some("line 1"));
        history.clear();
        assert!(history.text(false).is_empty());
        assert!(history.0.lock().unwrap().owner == Some(owner));
    }

    #[test]
    fn oversized_log_lines_are_one_event_and_do_not_hide_later_messages() {
        let mut lines = Vec::new();
        let input = format!(
            "{}\r\nWARN {}\nERROR last",
            "x".repeat(LOG_LINE_BYTES),
            "\u{2603}".repeat(100_000)
        );
        // Force both multibyte characters and CRLF across buffer boundaries.
        let reader = std::io::BufReader::with_capacity(7, input.as_bytes());
        drain_log(reader, |line| lines.push(line)).unwrap();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], "x".repeat(LOG_LINE_BYTES));
        assert!(lines[1].starts_with("WARN "));
        assert!(lines[1].ends_with(LOG_TRUNCATED));
        assert!(lines[1].len() <= LOG_LINE_BYTES);
        assert_eq!(lines[2], "ERROR last");
    }

    #[test]
    fn malformed_log_bytes_do_not_stop_the_reader_or_expand_past_the_limit() {
        let mut lines = Vec::new();
        let mut input = vec![0xff; LOG_LINE_BYTES];
        input.extend_from_slice(b"\nWARN bad \xff\n\n\x1b[31mERROR restored\x1b[0m\n");
        drain_log(input.as_slice(), |line| lines.push(line)).unwrap();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].len() <= LOG_LINE_BYTES);
        assert!(lines[0].ends_with(LOG_TRUNCATED));
        assert_eq!(lines[1], "WARN bad \u{fffd}");
        assert_eq!(lines[2], "ERROR restored");
    }
}
