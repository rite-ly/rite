//! `rite run`: execute a ceremony interactively.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use clap::{Args as ClapArgs, ValueEnum};
use crossbeam_channel::unbounded;
use rite_runtime::terminal::line;

use rite_runtime::{
    ExecEvent, ExecutionError, ExecutionSummary, Executor, InMemorySink, JsonlFileSink,
    StartupSnapshot, TranscriptSink, UiCommand,
};

use crate::common::{
    InputArgs, build_inputs_or_exit, parse_key_value, preflight_check_materials,
    prompt_missing_params, utf8_env,
};

/// Which frontend drives the ceremony.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Frontend {
    /// Interactive terminal interface; selected by default when stdout is a terminal.
    #[cfg(feature = "tui")]
    Tui,
    /// Plain-text interface that reads from stdin and writes to stdout.
    Console,
    /// Automatically answer supported prompts; intended for CI and smoke tests.
    Headless,
}

#[derive(ClapArgs, Debug)]
#[command(after_long_help = crate::common::INPUT_ENV_HELP)]
pub struct Args {
    /// Path to the ceremony YAML file
    pub file: PathBuf,
    #[command(flatten)]
    pub input: InputArgs,
    /// Do not prompt for missing parameters
    #[arg(long)]
    pub no_prompt: bool,
    /// Rehearse with mock backends instead of using configured backends
    #[arg(long)]
    pub dry_run: bool,
    /// Parent directory for run output (default: current directory)
    #[arg(short, long)]
    pub output: Option<PathBuf>,
    /// Keep the transcript in memory instead of writing it to disk
    #[arg(long)]
    pub no_transcript: bool,
    /// Interface for the ceremony (selected automatically when omitted)
    ///
    /// Rite uses `tui` when stdout is a terminal and this build includes the
    /// `tui` feature; otherwise it uses `console`.
    #[arg(long, value_enum)]
    pub frontend: Option<Frontend>,
    /// Load a PKCS#11 backend's module from PATH
    ///
    /// The module is the vendor's library, and where it is installed depends
    /// on the machine. This takes precedence over a default `module` in the
    /// ceremony. `RITE_BACKEND_MODULE_<NAME>` sets it too, with the backend
    /// name in capitals and `-` written `_`; the flag wins.
    #[arg(long = "backend-module", value_name = "NAME=PATH")]
    pub backend_modules: Vec<String>,
}

pub fn run(args: Args) {
    let mut inputs = build_inputs_or_exit(&args.input);

    if !args.no_prompt {
        let (ceremony_opt, _diags) = rite_resolver::analyze(&args.file, None);
        if let Some(ceremony) = ceremony_opt {
            prompt_missing_params(&mut inputs, &ceremony);
        }
    }

    let result = rite_resolver::resolve_files(&args.file, Some(&inputs));

    if !result.errors.is_empty() {
        eoutln!("Validation errors:");
        for error in &result.errors {
            eoutln!("  - {}", error);
        }
        std::process::exit(1);
    }

    let Ok(resolved) = result.into_result() else {
        eoutln!("Internal error: resolution failed with no errors");
        std::process::exit(2);
    };

    refuse_what_this_build_cannot_run(&resolved, args.dry_run);
    let configs = backend_configs_or_exit(&args, &resolved);

    if let Err(e) = preflight_check_materials(&resolved) {
        eoutln!("Error: {}", &e);
        std::process::exit(1);
    }

    let output_config =
        rite_runtime::OutputConfig::for_ceremony(args.output, &resolved.metadata.name);
    let output_dir = output_config.base_dir().to_path_buf();

    if let Err(e) = std::fs::create_dir_all(&output_dir) {
        eoutln!("Failed to create output directory: {}", &e);
        std::process::exit(1);
    }

    // Backends from resolved configuration (lazy; no hardware touched yet).
    let mut backend_registry =
        rite_runtime::BackendRegistry::with_factory(rite_stdlib::stdlib_backend_factory());
    for (name, mut config) in configs {
        if args.dry_run {
            // Dry-run rehearsal: route every backend through the mock. It
            // performs real (software) crypto, so the ceremony runs end to end
            // without touching the declared provider's hardware.
            config.provider = rite_model::Provider::Mock;
        }
        if config.provider == rite_model::Provider::Mock {
            hold_declared_keys(&mut config, &name, &resolved);
        }
        backend_registry.declare(name, config);
    }

    let registry = rite_stdlib::default_registry();

    let sink: Box<dyn TranscriptSink> = if args.no_transcript {
        Box::new(InMemorySink::new())
    } else {
        let file_sink = JsonlFileSink::create(&output_dir).unwrap_or_else(|e| {
            eoutln!("Failed to create transcript: {}", &e);
            std::process::exit(1);
        });
        Box::new(file_sink)
    };

    // A dry run is a non-interactive rehearsal: default it to the headless
    // driver so prompts are auto-answered. An explicit `--frontend` still wins.
    let frontend = args.frontend.unwrap_or_else(|| {
        if args.dry_run {
            Frontend::Headless
        } else {
            default_frontend()
        }
    });

    let (cmd_tx, cmd_rx) = unbounded::<UiCommand>();
    let (event_tx, event_rx) = unbounded::<ExecEvent>();

    let startup = StartupSnapshot {
        system: crate::system_info::gather_system(),
        environment: crate::system_info::gather_environment(),
    };

    let executor = Executor::new(
        resolved,
        registry,
        backend_registry,
        output_config,
        args.dry_run,
        startup,
        crate::system_info::run_host(),
    )
    .with_rehearsal_anchors(rite_stdlib::rehearsal_anchors());
    let exec_handle = std::thread::spawn(move || executor.run(&cmd_rx, &event_tx, sink));

    let frontend_result = run_frontend(frontend, &cmd_tx, event_rx, args.dry_run);

    // Drop our cmd_tx so the executor's recv unblocks cleanly if the
    // frontend exits before the ceremony completes.
    drop(cmd_tx);

    let Ok(exec_result) = exec_handle.join() else {
        eoutln!("Executor thread panicked");
        std::process::exit(2);
    };

    if let Err(e) = frontend_result {
        eoutln!("Frontend error: {}", &e);
    }

    report_outcome(exec_result, &output_dir, &args.file, args.no_transcript);
}

/// Print the terminal summary and exit the process with the matching code.
///
/// On success prints the output directory, the transcript fingerprint and the
/// commands that check and keep the record (exit 0). On failure or operator
/// abort, exits non-zero: an abort is a deliberate stop rather than a failure,
/// but the ceremony did not complete either way. The transcript is recorded up
/// to the stopping point in both cases, so the output directory and the same
/// commands are printed so the operator can find and keep the evidence.
fn report_outcome(
    exec_result: Result<ExecutionSummary, ExecutionError>,
    output_dir: &Path,
    ceremony: &Path,
    no_transcript: bool,
) -> ! {
    match exec_result {
        Ok(summary) => {
            if !no_transcript {
                outln!("Output directory: {}", &output_dir.display());
                outln!("Transcript fingerprint: {}", summary.transcript_fingerprint);
                outln!();
                outln_text!("{}", next_steps(output_dir, ceremony));
            }
            std::process::exit(0);
        }
        Err(e) => {
            if matches!(e, ExecutionError::Aborted) {
                eoutln!("Ceremony aborted by the operator.");
            } else {
                eoutln!("Ceremony failed: {}", &e);
            }
            if !no_transcript {
                eoutln!("Output directory: {}", &output_dir.display());
                eoutln!();
                eoutln_text!("{}", next_steps(output_dir, ceremony));
            }
            std::process::exit(1);
        }
    }
}

/// The commands that check the run, render its report, and package it with
/// the ceremony it ran from, ready to copy.
fn next_steps(output_dir: &Path, ceremony: &Path) -> String {
    let output_dir = line(&output_dir.display()).to_string();
    let run = shell_arg(&output_dir);
    let bundle = shell_arg(&format!("{output_dir}-bundle"));
    let definition = shell_arg(&line(&ceremony.display()).to_string());
    format!(
        "Next steps:\n  \
         rite verify {run}\n  \
         rite report {run}\n  \
         rite bundle create {run} --definition {definition} -o {bundle}"
    )
}

/// `arg` as one shell word: unchanged when it holds only characters no shell
/// treats specially, single-quoted otherwise.
fn shell_arg(arg: &str) -> String {
    let plain = !arg.is_empty()
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:@+,=".contains(c));
    if plain {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

fn run_frontend(
    frontend: Frontend,
    cmd_tx: &crossbeam_channel::Sender<UiCommand>,
    event_rx: crossbeam_channel::Receiver<ExecEvent>,
    rehearsal: bool,
) -> std::io::Result<()> {
    match frontend {
        #[cfg(feature = "tui")]
        Frontend::Tui => rite_tui::run(cmd_tx, event_rx),
        Frontend::Console => crate::console::run(cmd_tx, &event_rx),
        Frontend::Headless => crate::headless::run(cmd_tx, &event_rx, rehearsal),
    }
}

fn default_frontend() -> Frontend {
    #[cfg(feature = "tui")]
    {
        if is_stdout_tty() {
            return Frontend::Tui;
        }
    }
    Frontend::Console
}

fn is_stdout_tty() -> bool {
    use std::io::IsTerminal;
    std::io::stdout().is_terminal()
}

/// Tell a mock backend which keys the ceremony declares it already holds, as
/// its `held_keys` config, so it stands in for each under the declared id
/// with the declared algorithm. A rehearsal then reads, signs with and
/// agrees with the key a device would hold.
fn hold_declared_keys(
    config: &mut rite_model::BackendConfig,
    backend: &str,
    resolved: &rite_model::Ceremony,
) {
    let held: serde_json::Map<String, serde_json::Value> = resolved
        .materials
        .iter()
        .filter_map(|(_, material)| match &material.kind {
            rite_model::MaterialKind::BackendKey(key) if key.backend == backend => {
                Some((key.key_id.to_string(), key.algorithm.as_str().into()))
            }
            _ => None,
        })
        .collect();
    if held.is_empty() {
        return;
    }
    set_extra(config, "held_keys", serde_json::Value::Object(held));
}

/// Set `key` in a backend's configuration to `value`. A configuration with
/// no keys besides `provider` may hold no map to insert into, so one is made.
fn set_extra(config: &mut rite_model::BackendConfig, key: &str, value: serde_json::Value) {
    let mut extra = config.extra.as_object().cloned().unwrap_or_default();
    extra.insert(key.to_string(), value);
    config.extra = extra.into();
}

/// Exit if this build lacks something the ceremony needs: an action, a step
/// parameter's value, or a backend's provider. Asked before any hardware is
/// touched, directory created, or transcript opened, rather than partway
/// through when execution reaches the step. `rite check` warns on actions
/// and parameters and does not ask about providers, since the executing
/// build may differ from the one that validated.
///
/// A dry run only warns about providers: it swaps in the mock for every
/// backend, so a hardware ceremony can be rehearsed on a build without the
/// hardware's provider, and the warning says the real run would stop here.
fn refuse_what_this_build_cannot_run(resolved: &rite_model::Ceremony, dry_run: bool) {
    let unsupported = crate::common::unsupported_action_names(resolved);
    if !unsupported.is_empty() {
        eoutln!("This build of rite cannot run this ceremony.");
        eoutln!("  Unsupported action(s): {}", &unsupported.join(", "));
        eoutln!("  Rebuild rite with the required feature(s) enabled.");
        std::process::exit(1);
    }

    let unsupported = crate::common::unsupported_step_params(resolved);
    if !unsupported.is_empty() {
        eoutln!(
            "This build cannot carry out {} step parameter(s):",
            unsupported.len()
        );
        for issue in &unsupported {
            eoutln!("  - step '{}': {}", issue.step.as_str(), &issue.message);
        }
        std::process::exit(1);
    }

    let unbuilt = crate::common::unbuilt_backends(resolved);
    if !unbuilt.is_empty() {
        if dry_run {
            eoutln!("Warning: this build of rite could not run this ceremony for real.");
        } else {
            eoutln!("This build of rite cannot run this ceremony.");
        }
        for (name, provider) in &unbuilt {
            eoutln!(
                "  Backend '{}': provider '{}' is not in this build",
                name,
                provider
            );
        }
        eoutln!("  Rebuild rite with the required feature(s) enabled.");
        if !dry_run {
            std::process::exit(1);
        }
    }
}

/// The prefix of the variable that names a PKCS#11 backend's module.
const BACKEND_MODULE_VAR: &str = "RITE_BACKEND_MODULE_";

/// The name of a backend as written after [`BACKEND_MODULE_VAR`]: in
/// capitals, with `-`, which a shell variable cannot hold, written `_`.
fn variable_name(backend: &str) -> String {
    backend.to_ascii_uppercase().replace('-', "_")
}

/// The module path given for each PKCS#11 backend, by backend name, from
/// `--backend-module` and `RITE_BACKEND_MODULE_<NAME>`, the flag winning.
///
/// A flag names a PKCS#11 backend of the ceremony exactly. A variable names
/// one by [`variable_name`], and one that names none is left alone: the
/// environment may serve other ceremonies. A variable that two backends, or
/// two variables that one backend, would answer to is refused rather than
/// settled by the order of the environment.
fn backend_modules(
    flags: &[String],
    env: impl Iterator<Item = (String, String)>,
    resolved: &rite_model::Ceremony,
) -> Result<BTreeMap<String, String>, String> {
    let pkcs11: Vec<&str> = resolved
        .backends
        .iter()
        .filter(|(_, config)| config.provider == rite_model::Provider::Pkcs11)
        .map(|(name, _)| name.as_str())
        .collect();

    let mut modules = BTreeMap::new();
    for (key, path) in env {
        let Some(suffix) = key.strip_prefix(BACKEND_MODULE_VAR) else {
            continue;
        };
        let suffix = suffix.to_ascii_uppercase();
        let named: Vec<&str> = pkcs11
            .iter()
            .copied()
            .filter(|name| variable_name(name) == suffix)
            .collect();
        match named.as_slice() {
            [] => {}
            [name] => {
                if modules.insert((*name).to_string(), path).is_some() {
                    return Err(format!(
                        "two {BACKEND_MODULE_VAR}* variables name the module of backend '{name}'"
                    ));
                }
            }
            several => {
                return Err(format!(
                    "{key} could name the module of {} backends; use --backend-module",
                    several.len()
                ));
            }
        }
    }
    for flag in flags {
        let (wanted, path) = parse_key_value(flag)?;
        if !pkcs11.contains(&wanted.as_str()) {
            return Err(format!(
                "--backend-module {wanted}: the ceremony has no PKCS#11 backend '{wanted}'"
            ));
        }
        modules.insert(wanted, path);
    }
    Ok(modules)
}

/// Each backend's configuration for this run, by name: the ceremony's, with
/// the module [`backend_modules`] names for it. Before a run that is not a
/// dry run, each is checked as its provider would read it, its module
/// included, and the run exits with the problems. A dry run replaces every
/// backend with the mock, so it checks none.
fn backend_configs_or_exit(
    args: &Args,
    resolved: &rite_model::Ceremony,
) -> BTreeMap<String, rite_model::BackendConfig> {
    let modules =
        backend_modules(&args.backend_modules, utf8_env(), resolved).unwrap_or_else(|e| {
            eoutln!("Invalid argument: {}", &e);
            std::process::exit(1);
        });
    let configs: BTreeMap<String, rite_model::BackendConfig> = resolved
        .backends
        .iter()
        .map(|(name, config)| {
            let mut config = config.clone();
            if let Some(module) = modules.get(name) {
                set_extra(&mut config, "module", module.as_str().into());
            }
            (name.clone(), config)
        })
        .collect();
    if !args.dry_run {
        let problems: Vec<String> = configs
            .iter()
            .filter_map(|(name, config)| {
                rite_stdlib::check_backend_config(name, config)
                    .err()
                    .map(|error| error.to_string())
            })
            .collect();
        if !problems.is_empty() {
            eoutln!("This ceremony's backends cannot be opened:");
            for problem in problems {
                eoutln!("  {}", &problem);
            }
            std::process::exit(1);
        }
    }
    configs
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A ceremony whose `backends` section is `backends`.
    fn with_pkcs11_yaml(backends: &str) -> String {
        format!(
            r#"
version: "0.3"
name: "Module test"
roles:
  operator: {{}}
backends:
{backends}sections:
  main:
    role: ${{role.operator}}
    steps:
      confirm:
        action: attest
        silent: true
        with:
          statement: "I confirm."
"#
        )
    }

    /// A ceremony with one PKCS#11 backend, `hsm`, and one other, `card`.
    fn with_pkcs11_backend() -> rite_model::Ceremony {
        rite_resolver::resolve(
            &with_pkcs11_yaml("  hsm:\n    provider: pkcs11\n  card:\n    provider: piv\n"),
            None,
        )
        .into_result()
        .expect("resolve")
    }

    fn var(name: &str, value: &str) -> (String, String) {
        (name.to_string(), value.to_string())
    }

    /// The flag takes precedence over the variable, and the variable's name
    /// matches the backend's whatever its case.
    #[test]
    fn a_flag_takes_precedence_over_the_variable() {
        let ceremony = with_pkcs11_backend();
        let from_env = backend_modules(
            &[],
            [var("RITE_BACKEND_MODULE_HSM", "/env/lib.so")].into_iter(),
            &ceremony,
        )
        .unwrap();
        assert_eq!(from_env.get("hsm").map(String::as_str), Some("/env/lib.so"));

        let both = backend_modules(
            &["hsm=/flag/lib.so".to_string()],
            [var("RITE_BACKEND_MODULE_HSM", "/env/lib.so")].into_iter(),
            &ceremony,
        )
        .unwrap();
        assert_eq!(both.get("hsm").map(String::as_str), Some("/flag/lib.so"));
    }

    /// A variable writes the backend name in capitals with `-` as `_`, and
    /// two variables for one backend are refused rather than settled by the
    /// order of the environment.
    #[test]
    fn a_variable_names_a_backend_in_capitals_with_underscores() {
        let ceremony = rite_resolver::resolve(
            &with_pkcs11_yaml("  root-ca:\n    provider: pkcs11\n"),
            None,
        )
        .into_result()
        .expect("resolve");
        let found = backend_modules(
            &[],
            [var("RITE_BACKEND_MODULE_ROOT_CA", "/lib.so")].into_iter(),
            &ceremony,
        )
        .unwrap();
        assert_eq!(found.get("root-ca").map(String::as_str), Some("/lib.so"));

        let error = backend_modules(
            &[],
            [
                var("RITE_BACKEND_MODULE_ROOT_CA", "/a.so"),
                var("RITE_BACKEND_MODULE_root_ca", "/b.so"),
            ]
            .into_iter(),
            &ceremony,
        )
        .unwrap_err();
        assert!(error.contains("two"), "{error}");
    }

    /// A key set on a backend whose entry holds no other key still reaches it.
    #[test]
    fn a_key_reaches_a_backend_with_no_other_key() {
        let mut config = rite_model::BackendConfig {
            provider: rite_model::Provider::Pkcs11,
            extra: serde_json::Value::Null,
        };
        set_extra(&mut config, "module", "/lib.so".into());
        assert_eq!(
            config.extra.get("module"),
            Some(&serde_json::json!("/lib.so"))
        );
    }

    /// A flag naming no PKCS#11 backend is a mistake on the command line; a
    /// variable naming none may serve another ceremony and is left alone.
    #[test]
    fn a_flag_must_name_a_pkcs11_backend_and_a_variable_need_not() {
        let ceremony = with_pkcs11_backend();
        for flag in ["card=/lib.so", "nothing=/lib.so", "HSM=/lib.so"] {
            let error =
                backend_modules(&[flag.to_string()], std::iter::empty(), &ceremony).unwrap_err();
            assert!(error.contains("no PKCS#11 backend"), "{flag}: {error}");
        }
        let ignored = backend_modules(
            &[],
            [var("RITE_BACKEND_MODULE_CARD", "/lib.so")].into_iter(),
            &ceremony,
        )
        .unwrap();
        assert!(ignored.is_empty(), "{ignored:?}");
    }

    #[test]
    fn next_steps_name_the_run_and_the_ceremony() {
        let text = next_steps(
            Path::new("./root-ca-20260924T101500"),
            Path::new("root.rite.yaml"),
        );
        assert_eq!(
            text,
            "Next steps:\n  \
             rite verify ./root-ca-20260924T101500\n  \
             rite report ./root-ca-20260924T101500\n  \
             rite bundle create ./root-ca-20260924T101500 --definition root.rite.yaml \
             -o ./root-ca-20260924T101500-bundle"
        );
    }

    #[test]
    fn shell_arguments_are_quoted_when_needed() {
        assert_eq!(shell_arg("runs/a-1"), "runs/a-1");
        assert_eq!(shell_arg("my runs/a"), "'my runs/a'");
        assert_eq!(shell_arg("it's"), "'it'\\''s'");
    }
}
