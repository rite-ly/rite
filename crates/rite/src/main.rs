//! CLI for validating and running Rite ceremonies.

// Output goes through the `output` module, which escapes control characters.
#![warn(clippy::print_stderr)]

#[macro_use]
mod output;

mod bundle;
mod check;
mod common;
mod console;
mod container_checks;
mod headless;
#[cfg(feature = "render")]
mod report;
mod run;
#[cfg(feature = "render")]
mod script;
mod serial_checks;
mod system;
mod system_info;
mod verify;
mod version;

use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::{Shell, generate};

#[cfg(feature = "render")]
const TOP_LEVEL_AFTER_HELP: &str = "\
Lifecycle:
  rite check  ceremony.rite.yaml  # validate
  rite script ceremony.rite.yaml  # generate script
  rite run    ceremony.rite.yaml  # execute with transcript
  rite verify <transcript-or-dir> # verify integrity
  rite report <transcript-or-dir> # generate audit report

Evidence bundles:
  rite bundle create <output-dir> --definition ceremony.rite.yaml -o <bundle>
  rite bundle disclose <bundle> --level public -o <disclosure>

Exit codes:
  0  Success
  1  A negative result or bad input (invalid ceremony, failed verification)
  2  A usage error, or an unexpected internal fault
";

#[cfg(not(feature = "render"))]
const TOP_LEVEL_AFTER_HELP: &str = "\
Lifecycle:
  rite check  ceremony.rite.yaml  # validate
  rite run    ceremony.rite.yaml  # execute with transcript
  rite verify <transcript-or-dir> # verify integrity

Evidence bundles:
  rite bundle create <output-dir> --definition ceremony.rite.yaml -o <bundle>
  rite bundle disclose <bundle> --level public -o <disclosure>

Exit codes:
  0  Success
  1  A negative result or bad input (invalid ceremony, failed verification)
  2  A usage error, or an unexpected internal fault
";

#[derive(Parser)]
#[command(name = "rite")]
#[command(version)]
#[command(about = "A CLI for cryptographic key ceremonies", long_about = None)]
#[command(after_help = TOP_LEVEL_AFTER_HELP)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Validate a ceremony definition without running it
    ///
    /// Resolves the ceremony and reports diagnostics (missing references,
    /// undefined roles, schema errors, actions unsupported by this build), or a
    /// summary of what it contains.
    Check(check::Args),
    /// Run a ceremony and record its transcript
    ///
    /// Walks the operator and witnesses through each step, performs the
    /// machine-verifiable actions, and writes a timestamped output directory
    /// with the artifacts and an append-only transcript.
    Run(run::Args),
    /// Verify a ceremony transcript's integrity
    ///
    /// Re-checks the append-only hash chain, re-derives the recorded entropy,
    /// checks that each issued certificate carries the serial drawn for it,
    /// and, for a run directory or a bundle, re-hashes the artifacts against
    /// their recorded digests and reads each wrapped key back to confirm it was
    /// produced the way the transcript says. For a bundle, it also checks the
    /// index and the ceremony definition, and for a disclosure, that exactly
    /// the facts above its level are withheld. Verification shows internal
    /// consistency only: compare the printed fingerprint with the one the
    /// operators wrote down to tie the transcript to the ceremony they
    /// witnessed.
    Verify(verify::Args),
    /// Create and derive evidence bundles
    ///
    /// A bundle packages a run's transcript with the ceremony definition and
    /// the artifacts, for keeping and for handing to an auditor.
    Bundle {
        #[command(subcommand)]
        command: bundle::Command,
    },
    /// Render a ceremony as a printable protocol
    ///
    /// Produces a self-contained HTML document that participants follow and
    /// complete by hand during the ceremony. When a step shows a value to
    /// write down, also produces the worksheets: one page per such step,
    /// with the encoding's fixed parts printed and a box for every character.
    #[cfg(feature = "render")]
    Script(script::Args),
    /// Render a post-ceremony report from a transcript
    ///
    /// Produces a self-contained HTML report of a completed run, for
    /// stakeholders and auditors.
    #[cfg(feature = "render")]
    Report(report::Args),
    /// Print version and build information
    Version(version::Args),
    /// Print what the platform and network probes report on this machine
    ///
    /// The operating system, a Rite Live system, a container or virtual
    /// machine, the security features, each network interface with its
    /// traffic, the default routes and the radios. Addresses and MAC addresses
    /// are counted, not printed.
    #[command(hide = true)]
    System,
    /// Print a shell completion script
    #[command(hide = true)]
    Completions {
        /// Shell to generate completions for
        shell: Shell,
    },
}

fn main() {
    match Cli::parse().command {
        Commands::Check(args) => check::run(&args),
        Commands::Run(args) => run::run(args),
        Commands::Verify(args) => verify::run(&args),
        Commands::Bundle { command } => bundle::run(&command),
        #[cfg(feature = "render")]
        Commands::Script(args) => script::run(&args),
        #[cfg(feature = "render")]
        Commands::Report(args) => report::run(&args),
        Commands::Version(args) => version::run(&args),
        Commands::System => system::run(),
        Commands::Completions { shell } => {
            let mut cmd = Cli::command();
            let bin_name = cmd.get_name().to_string();
            generate(shell, &mut cmd, bin_name, &mut std::io::stdout());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;
    #[cfg(feature = "render")]
    use std::fmt::Write as _;

    #[test]
    fn supports_top_level_version_flag() {
        match Cli::try_parse_from(["rite", "--version"]) {
            Ok(_) => panic!("--version should exit"),
            Err(err) => assert_eq!(err.kind(), ErrorKind::DisplayVersion),
        }
    }

    /// The commands `docs/reference/cli-help.md` shows, in its order.
    #[cfg(feature = "render")]
    const DOCUMENTED_COMMANDS: &[&str] = &[
        "check",
        "script",
        "run",
        "verify",
        "bundle create",
        "bundle disclose",
        "report",
        "completions",
        "version",
    ];

    /// The `--help` output of `rite <command>`, as the binary prints it.
    #[cfg(feature = "render")]
    fn long_help(command: &str) -> String {
        let args = std::iter::once("rite")
            .chain(command.split(' '))
            .chain(std::iter::once("--help"));
        match Cli::try_parse_from(args) {
            Ok(_) => panic!("rite {command} --help should exit"),
            Err(err) => {
                assert_eq!(err.kind(), ErrorKind::DisplayHelp, "rite {command} --help");
                err.to_string()
            }
        }
    }

    /// `docs/reference/cli-help.md`, generated from the command definitions.
    #[cfg(feature = "render")]
    fn cli_help_page() -> String {
        let exit_codes = TOP_LEVEL_AFTER_HELP
            .split_once("Exit codes:\n")
            .expect("the top-level help lists the exit codes")
            .1
            .lines()
            .map(str::trim_start)
            .collect::<Vec<_>>()
            .join("\n");
        let mut page = format!(
            "# CLI help\n\n\
             The full `--help` output for every `rite` command, reproduced verbatim. For\n\
             explanations and examples, see the [CLI](cli.md) page.\n\n\
             ## Exit codes\n\n```text\n{exit_codes}\n```\n"
        );
        for command in DOCUMENTED_COMMANDS {
            write!(page, "\n## `rite {command}`\n\n```text\n").expect("write to a String");
            for line in long_help(command).lines() {
                writeln!(page, "{}", line.trim_end()).expect("write to a String");
            }
            page.push_str("```\n");
        }
        page
    }

    /// Fails when the committed page differs from the generated one, or
    /// writes it when `RITE_UPDATE_DOCS` is set.
    #[cfg(feature = "render")]
    #[test]
    fn cli_help_page_is_current() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/reference/cli-help.md");
        let generated = cli_help_page();
        if std::env::var_os("RITE_UPDATE_DOCS").is_some() {
            std::fs::write(&path, generated).expect("write cli-help.md");
            return;
        }
        let committed = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(
            committed == generated,
            "docs/reference/cli-help.md is not the generated help; run \
             `RITE_UPDATE_DOCS=1 cargo test -p rite cli_help_page` and commit the result"
        );
    }
}
