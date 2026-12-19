//! Escapes unsafe terminal characters in displayed text.
//!
//! Strings from ceremony files, transcripts and bundles may be written by
//! someone else. Terminal controls can change what the operator sees or make
//! a forged line appear. Bidirectional controls can reorder displayed text.
//! This module escapes C1 controls and bidirectional controls as well as
//! other unsafe terminal characters.
//!
//! [`line()`] also escapes line feeds, for values that must stay on one line.
//! [`text`] keeps line feeds, for messages that may span lines. [`Writer`]
//! applies [`text`] to a byte stream and zeroes the temporary copies it makes.

use std::fmt::{self, Write as _};
use std::io;

use zeroize::{Zeroize as _, Zeroizing};

/// Escapes control characters in `value`, including line feeds.
pub fn line<T: fmt::Display + ?Sized>(value: &T) -> Escaped<'_, T> {
    Escaped {
        value,
        newlines: Newlines::Escape,
    }
}

/// Escapes control characters in `value`, keeping line feeds.
pub fn text<T: fmt::Display + ?Sized>(value: &T) -> Escaped<'_, T> {
    Escaped {
        value,
        newlines: Newlines::Keep,
    }
}

/// A value formatted with control characters escaped by [`line()`] or [`text`].
#[derive(Debug)]
pub struct Escaped<'a, T: ?Sized> {
    value: &'a T,
    newlines: Newlines,
}

impl<T: fmt::Display + ?Sized> fmt::Display for Escaped<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            Escaping {
                out: f,
                newlines: self.newlines,
            },
            "{}",
            self.value
        )
    }
}

/// Whether line feeds are escaped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Newlines {
    Keep,
    Escape,
}

/// Escapes controls and directional marks that can alter terminal display.
fn is_unsafe(c: char, newlines: Newlines) -> bool {
    match c {
        // A tab moves the cursor forward only, and output uses it for layout.
        '\t' => false,
        '\n' => newlines == Newlines::Escape,
        // C0, DEL and C1: ESC, carriage return, backspace, and the 8-bit CSI
        // that some terminals read as ESC [.
        c if c.is_control() => true,
        // Arabic letter mark, left-to-right and right-to-left marks, the
        // embeddings and overrides, and the isolates.
        '\u{061c}'
        | '\u{200e}'
        | '\u{200f}'
        | '\u{202a}'..='\u{202e}'
        | '\u{2066}'..='\u{2069}' => true,
        _ => false,
    }
}

/// Writes escaped characters to the formatter.
struct Escaping<W> {
    out: W,
    newlines: Newlines,
}

impl<W: fmt::Write> fmt::Write for Escaping<W> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let mut start = 0;
        for (at, c) in s.char_indices() {
            if is_unsafe(c, self.newlines) {
                self.out.write_str(s.get(start..at).unwrap_or_default())?;
                write!(self.out, "{}", c.escape_unicode())?;
                start = at.saturating_add(c.len_utf8());
            }
        }
        self.out.write_str(s.get(start..).unwrap_or_default())
    }
}

/// An [`io::Write`] that escapes unsafe terminal characters and keeps line feeds.
///
/// Invalid UTF-8 bytes are escaped individually. Incomplete UTF-8 sequences
/// are held until a later write completes them. Temporary copies are zeroed
/// when freed because revealed values may pass through this writer.
#[derive(Debug)]
pub struct Writer<W: io::Write> {
    inner: W,
    /// Bytes at the end of the previous write that may complete a UTF-8 sequence.
    pending: Zeroizing<Vec<u8>>,
}

impl<W: io::Write> Writer<W> {
    /// Wraps `inner` to escape control characters in writes.
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            pending: Zeroizing::new(Vec::new()),
        }
    }
}

impl<W: io::Write> io::Write for Writer<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // A revealed seed or share may pass through; zero this copy when freed.
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            self.pending.len().saturating_add(buf.len()),
        ));
        bytes.extend_from_slice(&self.pending);
        bytes.extend_from_slice(buf);
        self.pending.zeroize();
        let mut out = Zeroizing::new(String::with_capacity(bytes.len()));
        let mut escaping = Escaping {
            out: &mut *out,
            newlines: Newlines::Keep,
        };
        let mut rest = bytes.as_slice();
        loop {
            match std::str::from_utf8(rest) {
                Ok(valid) => {
                    escaping.write_str(valid).map_err(io::Error::other)?;
                    break;
                }
                Err(e) => {
                    let (valid, after) = rest.split_at(e.valid_up_to());
                    // `valid_up_to` marks the end of the valid prefix.
                    let valid = std::str::from_utf8(valid).unwrap_or_default();
                    escaping.write_str(valid).map_err(io::Error::other)?;
                    match e.error_len() {
                        // Keep an incomplete sequence for the next write.
                        None => {
                            self.pending.extend_from_slice(after);
                            break;
                        }
                        Some(len) => {
                            let (bad, after) = after.split_at(len);
                            for byte in bad {
                                write!(escaping.out, "\\x{byte:02x}").map_err(io::Error::other)?;
                            }
                            rest = after;
                        }
                    }
                }
            }
        }
        self.inner.write_all(out.as_bytes())?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::{Writer, line, text};

    #[test]
    fn plain_text_is_unchanged() {
        let s = "Step 2 (wrap), role: custodian\tcafé 🦀";
        assert_eq!(line(s).to_string(), s);
        assert_eq!(text(s).to_string(), s);
    }

    #[test]
    fn escape_sequences_are_shown_not_run() {
        let s = "rite 0.9\u{1b}[1A\u{1b}[2K\rforged";
        assert_eq!(
            line(s).to_string(),
            "rite 0.9\\u{1b}[1A\\u{1b}[2K\\u{d}forged"
        );
    }

    #[test]
    fn a_line_cannot_add_a_line() {
        let s = "x\nTranscript fingerprint: sha256:00";
        assert_eq!(
            line(s).to_string(),
            "x\\u{a}Transcript fingerprint: sha256:00"
        );
        assert_eq!(text(s).to_string(), s);
    }

    #[test]
    fn c1_del_and_bidi_controls_are_escaped() {
        assert_eq!(line("a\u{9b}b").to_string(), "a\\u{9b}b");
        assert_eq!(line("a\u{7f}b").to_string(), "a\\u{7f}b");
        assert_eq!(line("a\u{202e}b").to_string(), "a\\u{202e}b");
        assert_eq!(line("a\u{2067}b").to_string(), "a\\u{2067}b");
    }

    #[test]
    fn escaping_twice_changes_nothing() {
        let once = line("a\u{1b}[2K\nb").to_string();
        assert_eq!(line(&once).to_string(), once);
        assert_eq!(text(&once).to_string(), once);
    }

    #[test]
    fn any_display_value_is_escaped() {
        let args = format_args!("{}-{}", "a\u{1b}", 1);
        assert_eq!(text(&args).to_string(), "a\\u{1b}-1");
    }

    #[test]
    fn the_writer_keeps_lines_and_escapes_the_rest() {
        let mut out = Writer::new(Vec::new());
        write!(out, "one\u{1b}[2K\ntwo\r\n").unwrap();
        assert_eq!(out.inner, b"one\\u{1b}[2K\ntwo\\u{d}\n");
    }

    /// U+009B is two bytes in UTF-8; split across writes it is still caught.
    #[test]
    fn the_writer_joins_a_sequence_split_across_writes() {
        let mut out = Writer::new(Vec::new());
        out.write_all(b"a\xc2").unwrap();
        out.write_all(b"\x9bb").unwrap();
        assert_eq!(out.inner, b"a\\u{9b}b");
    }

    #[test]
    fn the_writer_escapes_bytes_that_are_not_utf8() {
        let mut out = Writer::new(Vec::new());
        out.write_all(b"a\x9b[2Kb").unwrap();
        assert_eq!(out.inner, b"a\\x9b[2Kb");
    }
}
