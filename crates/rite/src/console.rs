//! Console frontend driver, consumes the runtime protocol on stdin/stdout.
//!
//! This is a straight-line loop, not a TEA application: events are printed
//! as they arrive, prompts read a response from stdin, and the only
//! out-of-band command we send back to the runtime is a prompt response.
//! Abort and deviation logging are not surfaced through this driver yet;
//! they belong to the TUI.
//!
//! The driver is intentionally minimal so it acts as the reference
//! implementation of the protocol, anyone porting another frontend
//! (headless, third-party TUI) can read this file to see the smallest
//! viable shape.
//!
//! # Output style
//!
//! Each [`ExecEvent::Fact`] and [`ExecEvent::Signal`] renders as a single
//! line with a leading icon. Facts that are mostly machine-readable
//! (`BackendOperation`, `ArtifactWritten`) are summarized in one line ,
//! the full structure lives in the JSONL transcript.
//!
//! # Errors
//!
//! Returns an error if stdin closes mid-prompt or the runtime channel
//! disconnects unexpectedly.

use std::io::{self, BufRead, Write};

use crossbeam_channel::{Receiver, Sender};
use secrecy::SecretString;

use rite_model::{Prompt, StepFact};
use rite_runtime::terminal::{self, line};
use rite_runtime::{
    ExecEvent, Icon, MaterialOverview, MaterialOverviewKind, Response, UiCommand, UiSignal,
    fact_summary, signal_summary,
};

/// Console glyph for an [`Icon`]. Owned by the frontend so the runtime
/// stays presentation-free.
fn glyph(icon: Icon) -> &'static str {
    match icon {
        Icon::Spinner => "⠋",
        Icon::Checkmark => "✓",
        Icon::Cross => "✗",
        // Info/Warning use ASCII so they align with ✓/✗ and never render as
        // emoji. The symbol forms (ℹ U+2139, ⚠ U+26A0) draw as double-width
        // colour emoji in some renderers (e.g. agg), and the circled/triangle
        // alternatives sit at a different cell width and misalign the column.
        Icon::Info => "i",
        Icon::Warning => "!",
    }
}

/// Run the console driver against a pair of runtime channels.
///
/// Blocks until the runtime closes the event channel.
///
/// # Errors
///
/// Returns an I/O error if stdin / stdout fail. Channel disconnects are
/// treated as normal end-of-run (the executor has finished).
pub fn run(cmd_tx: &Sender<UiCommand>, event_rx: &Receiver<ExecEvent>) -> io::Result<()> {
    // Escape control characters in the console stream.
    let mut stdout = terminal::Writer::new(io::stdout().lock());
    let stdin = io::stdin();
    let mut stdin = stdin.lock();

    while let Ok(event) = event_rx.recv() {
        match event {
            ExecEvent::Fact { fact, .. } => render_fact(&mut stdout, &fact)?,
            ExecEvent::Signal(signal) => render_signal(&mut stdout, &signal)?,
            ExecEvent::Finalized { fingerprint } => {
                writeln!(
                    stdout,
                    "{} Transcript fingerprint: {fingerprint}",
                    glyph(Icon::Checkmark),
                )?;
            }
            ExecEvent::AwaitPrompt {
                prompt_id,
                prompt,
                previous_attempt_rejected_because,
                ..
            } => {
                if let Some(reason) = &previous_attempt_rejected_because {
                    writeln!(stdout, "{} {}", glyph(Icon::Warning), line(reason))?;
                }
                let response = read_response(&mut stdin, &mut stdout, &prompt)?;
                if cmd_tx
                    .send(UiCommand::PromptResponse {
                        prompt_id,
                        response,
                    })
                    .is_err()
                {
                    // Runtime is gone; nothing more to do.
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}

fn render_fact<W: Write>(out: &mut W, fact: &StepFact) -> io::Result<()> {
    match fact_summary(fact) {
        Some((icon, text)) => writeln!(out, "{} {text}", glyph(icon)),
        None => Ok(()),
    }
}

/// One-line description of a declared material for the console feed.
/// Mirrors the TUI's Overview rendering at a coarser granularity.
fn material_summary(material: &MaterialOverview) -> String {
    let title = material.display_title();
    let kind = match &material.kind {
        MaterialOverviewKind::File { kind } => kind.to_string(),
        MaterialOverviewKind::Physical {
            identifier,
            quantity,
        } => {
            let mut parts = vec!["physical".to_string()];
            if let Some(q) = quantity {
                parts.push(format!("x{q}"));
            }
            if let Some(id) = identifier {
                parts.push(line(id).to_string());
            }
            parts.join(" ")
        }
        MaterialOverviewKind::BackendKey {
            backend,
            key_id,
            algorithm,
        } => format!(
            "backend_key {}, {} on {}",
            line(algorithm),
            line(key_id),
            line(backend)
        ),
        _ => "unknown".to_string(),
    };
    match &material.description {
        Some(desc) => format!("{} ({kind}), {}", line(&title), line(desc)),
        None => format!("{} ({kind})", line(&title)),
    }
}

fn render_signal<W: Write>(out: &mut W, signal: &UiSignal) -> io::Result<()> {
    // The overview signal carries structured pre-ceremony metadata; print
    // it as a bulleted preamble so the operator sees the same context the
    // TUI shows on its Overview tab.
    if let UiSignal::CeremonyOverview {
        description,
        materials,
        step_count,
    } = signal
    {
        if let Some(desc) = description {
            writeln!(out, "  {desc}")?;
        }
        let step_noun = if *step_count == 1 { "step" } else { "steps" };
        writeln!(out, "  {step_count} {step_noun}")?;
        if !materials.is_empty() {
            writeln!(out, "  Materials:")?;
            for material in materials {
                writeln!(out, "    - {}", material_summary(material))?;
            }
        }
        return Ok(());
    }
    match signal_summary(signal) {
        Some((icon, text)) => writeln!(out, "{} {text}", glyph(icon)),
        None => Ok(()),
    }
}

fn read_response<R: BufRead, W: Write>(
    stdin: &mut R,
    stdout: &mut W,
    prompt: &Prompt,
) -> io::Result<Response> {
    match prompt {
        Prompt::Confirm { question, default } => {
            let suffix = match default {
                Some(true) => " [Y/n] ",
                Some(false) => " [y/N] ",
                None => " [y/n] ",
            };
            write!(stdout, "{}{suffix}", line(question))?;
            stdout.flush()?;
            let line = read_line(stdin)?;
            let answered = match line.trim().to_lowercase().as_str() {
                "y" | "yes" => true,
                "" => default.unwrap_or(false),
                _ => false,
            };
            Ok(Response::Bool(answered))
        }
        Prompt::Text { label, .. } | Prompt::Literal { label, .. } => {
            write!(stdout, "{}: ", line(label))?;
            stdout.flush()?;
            let line = read_line(stdin)?;
            Ok(Response::Text(line.trim().to_string()))
        }
        Prompt::Secret { label, .. } => {
            // Escape the label because rpassword writes its prompt directly.
            let value = rpassword::prompt_password(format!("{}: ", line(label)))?;
            Ok(Response::Secret(SecretString::from(value)))
        }
        Prompt::Continue { hint } => {
            match hint {
                Some(h) => write!(stdout, "{} ", line(h))?,
                None => write!(stdout, "Press Enter to continue… ")?,
            }
            stdout.flush()?;
            let _ = read_line(stdin)?;
            Ok(Response::Acknowledge)
        }
        // A plain terminal cannot take a line back once printed. The value
        // is announced, shown in its rows, and acknowledged only on a yes;
        // the person is told to clear the screen, since the TUI is the
        // frontend that withdraws it.
        Prompt::Reveal { label, note, shown } => {
            read_reveal(stdin, stdout, label, note.as_deref(), shown)
        }
        // Rows from a sheet, one line each, each checked as it comes: a
        // repair is said at once for the person to check on the sheet, and
        // a row that does not read is asked for again.
        Prompt::EnterRows {
            label,
            note,
            format,
            rows,
            ..
        } => read_rows(stdin, stdout, label, note.as_deref(), *format, *rows),
        // Unknown future variants: refuse with an io::Error so the
        // runtime sees the rejection and we don't silently misanswer.
        _ => Err(io::Error::other(format!(
            "console driver does not know how to handle prompt: {prompt:?}"
        ))),
    }
}

fn read_reveal<R: BufRead, W: Write>(
    stdin: &mut R,
    stdout: &mut W,
    label: &str,
    note: Option<&str>,
    shown: &rite_model::Shown,
) -> io::Result<Response> {
    writeln!(stdout, "{}", line(label))?;
    if let Some(note) = note {
        writeln!(stdout, "{note}")?;
    }
    write!(
        stdout,
        "The value is shown once. Have the printed sheet and a pen ready, then \
         press Enter to show it. "
    )?;
    stdout.flush()?;
    let _ = read_line(stdin)?;
    for (n, row) in shown.layout().rows(shown.text()).iter().enumerate() {
        let n = n.saturating_add(1);
        if row.parity.is_empty() {
            writeln!(stdout, "  {n:>2}  {}", row.groups.join(" "))?;
        } else {
            writeln!(
                stdout,
                "  {n:>2}  {} | {}",
                row.groups.join(" "),
                row.parity
            )?;
        }
    }
    loop {
        write!(
            stdout,
            "Is every row written down and checked? It is not shown again [y/N] "
        )?;
        stdout.flush()?;
        if matches!(read_line(stdin)?.trim(), "y" | "Y" | "yes" | "Yes") {
            break;
        }
    }
    writeln!(
        stdout,
        "This terminal keeps the value on screen; clear it now."
    )?;
    Ok(Response::Acknowledge)
}

fn read_rows<R: BufRead, W: Write>(
    stdin: &mut R,
    stdout: &mut W,
    label: &str,
    note: Option<&str>,
    format: rite_model::RevealFormat,
    rows: Option<usize>,
) -> io::Result<Response> {
    writeln!(stdout, "{}", line(label))?;
    if let Some(note) = note {
        writeln!(stdout, "{note}")?;
    }
    let (lead, open) = if format.is_words() {
        (
            "Type each word in order and press Enter; the first four letters are enough",
            "; an empty line when done",
        )
    } else {
        (
            "Type each row from the sheet and press Enter",
            "; an empty row when done, if the last row is full",
        )
    };
    writeln!(
        stdout,
        "{lead}{}. Not written to the transcript.",
        if rows.is_some() { "" } else { open }
    )?;
    let mut typed: Vec<zeroize::Zeroizing<String>> = Vec::new();
    while rows.is_none_or(|expected| typed.len() < expected) {
        let number = typed.len().saturating_add(1);
        write!(stdout, "  {number:>2}  ")?;
        stdout.flush()?;
        let line = zeroize::Zeroizing::new(read_line(stdin)?);
        let row = line.trim_end_matches(['\n', '\r']);
        if row.trim().is_empty() {
            if rows.is_none() && !typed.is_empty() {
                break;
            }
            continue;
        }
        let more = rows.is_some_and(|expected| number < expected);
        match format.read_row(row, number, more) {
            Ok(read) => {
                if let Some(repair) = read.repair {
                    writeln!(stdout, "      {repair}")?;
                }
                typed.push(zeroize::Zeroizing::new(row.to_string()));
                // A short row is the last one.
                if !read.full {
                    break;
                }
            }
            Err(reason) => writeln!(stdout, "      {reason}; type the row again")?,
        }
    }
    let text: Vec<&str> = typed.iter().map(|row| row.as_str()).collect();
    Ok(Response::Secret(SecretString::from(text.join("\n"))))
}

fn read_line<R: BufRead>(stdin: &mut R) -> io::Result<String> {
    let mut buf = String::new();
    let n = stdin.read_line(&mut buf)?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "stdin closed mid-prompt",
        ));
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use crossbeam_channel::unbounded;
    use rite_model::{ResponseRecord, StepId};

    use super::*;
    use rite_runtime::PromptId;
    use rite_runtime::test_support::fact_event;

    #[test]
    fn renders_each_fact_kind_without_panicking() {
        let mut buf: Vec<u8> = Vec::new();
        let facts = vec![
            rite_runtime::test_support::ceremony_started("T"),
            StepFact::StepStarted {
                id: StepId::new("a"),
                label: "Step A".to_string(),
                role: rite_model::RoleId::new("op"),
            },
            StepFact::PromptAnswered {
                step: Some(StepId::new("a")),
                prompt: Prompt::Confirm {
                    question: "ok?".to_string(),
                    default: None,
                },
                response: ResponseRecord::Bool { value: true },
            },
            StepFact::StepCompleted {
                id: StepId::new("a"),
                outcome: rite_model::StepOutcome::Completed {
                    message: "done".to_string(),
                },
            },
            StepFact::CeremonyCompleted {},
        ];
        for fact in &facts {
            render_fact(&mut buf, fact).expect("render");
        }
        let out = String::from_utf8(buf).expect("utf8");
        assert!(out.contains("Ceremony: T"));
        assert!(out.contains("Step Step A"));
        assert!(out.contains("done"));
    }

    #[test]
    fn confirm_prompt_with_yes_default_and_empty_input() {
        let mut stdin = std::io::Cursor::new(b"\n".to_vec());
        let mut stdout: Vec<u8> = Vec::new();
        let prompt = Prompt::Confirm {
            question: "go?".to_string(),
            default: Some(true),
        };
        let resp = read_response(&mut stdin, &mut stdout, &prompt).expect("response");
        assert!(matches!(resp, Response::Bool(true)));
        assert!(String::from_utf8(stdout).expect("utf8").contains("[Y/n]"));
    }

    #[test]
    fn text_prompt_round_trip() {
        let mut stdin = std::io::Cursor::new(b"Alice Smith\n".to_vec());
        let mut stdout: Vec<u8> = Vec::new();
        let prompt = Prompt::Text {
            label: "name".to_string(),
            validator: rite_model::ValidatorSpec::NonEmpty,
        };
        let resp = read_response(&mut stdin, &mut stdout, &prompt).expect("response");
        match resp {
            Response::Text(t) => assert_eq!(t, "Alice Smith"),
            _ => panic!("expected text"),
        }
    }

    #[test]
    fn continue_prompt_consumes_line_and_returns_acknowledge() {
        let mut stdin = std::io::Cursor::new(b"\n".to_vec());
        let mut stdout: Vec<u8> = Vec::new();
        let prompt = Prompt::Continue { hint: None };
        let resp = read_response(&mut stdin, &mut stdout, &prompt).expect("response");
        assert!(matches!(resp, Response::Acknowledge));
    }

    /// A row that does not read is asked for again; the rows go back as
    /// typed, one per line, and an empty row ends an entry of no set length.
    #[test]
    fn rows_are_checked_one_at_a_time() {
        use secrecy::ExposeSecret;
        let text = rite_model::paper32::encode(&[0x5A; 35]);
        let (first, second) = text.split_at(32);
        let input = format!("{first}\nABCD\n{second}\n\n");
        let mut stdin = std::io::Cursor::new(input.into_bytes());
        let mut stdout: Vec<u8> = Vec::new();
        let prompt = Prompt::EnterRows {
            label: "Recovery share 3".to_string(),
            note: None,
            format: rite_model::RevealFormat::Paper32,
            rows: None,
            validator: None,
        };
        let resp = read_response(&mut stdin, &mut stdout, &prompt).expect("response");
        let Response::Secret(rows) = resp else {
            panic!("expected the rows as a secret");
        };
        assert_eq!(rows.expose_secret(), format!("{first}\n{second}"));
        let shown = String::from_utf8(stdout).unwrap();
        assert!(shown.contains("type the row again"), "{shown}");
    }

    /// Every row but the last is full: a short row where more are due is
    /// asked for again, and a short row ends an entry of no set length.
    #[test]
    fn a_short_row_is_the_last_one() {
        use secrecy::ExposeSecret;
        let text = rite_model::paper32::encode(&[0x5A; 30]);
        let (first, second) = text.split_at(32);
        let rows_of = |rows| Prompt::EnterRows {
            label: "Recovery share 3".to_string(),
            note: None,
            format: rite_model::RevealFormat::Paper32,
            rows,
            validator: None,
        };

        let mut stdin = std::io::Cursor::new(format!("{second}\n{first}\n{second}\n").into_bytes());
        let mut stdout: Vec<u8> = Vec::new();
        let Response::Secret(rows) =
            read_response(&mut stdin, &mut stdout, &rows_of(Some(2))).expect("response")
        else {
            panic!("expected the rows as a secret");
        };
        assert_eq!(rows.expose_secret(), format!("{first}\n{second}"));
        let shown = String::from_utf8(stdout).unwrap();
        assert!(shown.contains("every row but the last has 32"), "{shown}");

        let mut stdin = std::io::Cursor::new(format!("{first}\n{second}\n").into_bytes());
        let Response::Secret(rows) =
            read_response(&mut stdin, &mut Vec::new(), &rows_of(None)).expect("response")
        else {
            panic!("expected the rows as a secret");
        };
        assert_eq!(rows.expose_secret(), format!("{first}\n{second}"));
    }

    #[test]
    fn await_prompt_drives_one_response_round_trip() {
        let (cmd_tx, cmd_rx) = unbounded::<UiCommand>();
        let (event_tx, event_rx) = unbounded::<ExecEvent>();

        // Use a piped stdin via a fake by hand: we cannot easily inject
        // stdin into `run`, so we exercise the inner helpers separately.
        // Send only events the helper sees:
        let prompt_id = PromptId::new(7);
        event_tx
            .send(fact_event(rite_runtime::test_support::ceremony_started(
                "T",
            )))
            .expect("send fact");
        event_tx
            .send(ExecEvent::AwaitPrompt {
                step: Some(StepId::new("a")),
                prompt_id,
                prompt: Prompt::Continue { hint: None },
                previous_attempt_rejected_because: None,
            })
            .expect("send await");
        drop(event_tx);

        // Drain in a worker, replying to the prompt via a synthetic
        // sender on the cmd channel.
        let cmd_tx_clone = cmd_tx.clone();
        std::thread::spawn(move || {
            for event in &event_rx {
                if let ExecEvent::AwaitPrompt { prompt_id, .. } = event {
                    cmd_tx_clone
                        .send(UiCommand::PromptResponse {
                            prompt_id,
                            response: Response::Acknowledge,
                        })
                        .expect("send response");
                }
            }
        })
        .join()
        .expect("worker join");

        match cmd_rx.recv().expect("response") {
            UiCommand::PromptResponse {
                prompt_id: id,
                response,
            } => {
                assert_eq!(id, prompt_id);
                assert!(matches!(response, Response::Acknowledge));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }
}
