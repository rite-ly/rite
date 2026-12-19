//! The CLI's terminal output macros.
//!
//! The plain macros escape control characters and line feeds through
//! [`terminal::line`]. The `_text` macros keep line feeds through
//! [`terminal::text`], for the CLI's own multi-line prose. Do not include
//! outside values in that prose.
//!
//! The `print_stdout` and `print_stderr` lints reject direct printing
//! elsewhere in the crate. Frontends use [`terminal::Writer`] for streams.
//! The `-o -` option writes a rendered document unchanged to stdout for
//! piping.

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::fmt;

use rite_runtime::terminal;

/// Prints one line, escaping control characters and line feeds.
macro_rules! outln {
    () => {
        $crate::output::stdout_line(format_args!(""))
    };
    ($($arg:tt)*) => {
        $crate::output::stdout_line(format_args!($($arg)*))
    };
}

/// Prints one line to stderr, escaping control characters and line feeds.
macro_rules! eoutln {
    () => {
        $crate::output::stderr_line(format_args!(""))
    };
    ($($arg:tt)*) => {
        $crate::output::stderr_line(format_args!($($arg)*))
    };
}

/// Prints to stderr, escaping control characters and line feeds.
macro_rules! eout {
    ($($arg:tt)*) => {
        $crate::output::stderr(format_args!($($arg)*))
    };
}

/// Prints multi-line CLI prose, escaping control characters but keeping line feeds.
macro_rules! outln_text {
    ($($arg:tt)*) => {
        $crate::output::stdout_text(format_args!($($arg)*))
    };
}

/// Prints multi-line CLI prose to stderr, escaping control characters but keeping line feeds.
macro_rules! eoutln_text {
    ($($arg:tt)*) => {
        $crate::output::stderr_text(format_args!($($arg)*))
    };
}

#[doc(hidden)]
pub fn stdout_line(args: fmt::Arguments<'_>) {
    println!("{}", terminal::line(&args));
}

#[doc(hidden)]
pub fn stderr_line(args: fmt::Arguments<'_>) {
    eprintln!("{}", terminal::line(&args));
}

#[doc(hidden)]
pub fn stderr(args: fmt::Arguments<'_>) {
    eprint!("{}", terminal::line(&args));
}

#[doc(hidden)]
pub fn stdout_text(args: fmt::Arguments<'_>) {
    println!("{}", terminal::text(&args));
}

#[doc(hidden)]
pub fn stderr_text(args: fmt::Arguments<'_>) {
    eprintln!("{}", terminal::text(&args));
}
