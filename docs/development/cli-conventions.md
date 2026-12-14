# CLI Conventions

Scope: `crates/rite`.

## Exit codes

- `0`: success
- `1`: command/domain/runtime failure
- `2`: CLI usage and argument parsing errors, and unexpected internal faults

## Output channels

- `stdout`: successful user-consumable command output
- `stderr`: diagnostics, warnings, errors, and progress/status messages
- Use `outln!`, `eoutln!` and `eout!` for single-line output; they escape
  control characters and line feeds. Use `outln_text!` or `eoutln_text!` for
  the CLI's own multi-line prose; they keep line feeds. See
  [Terminal safety](./crate-layout.md#terminal-safety).

## Input key normalization

- User-provided input keys should be normalized consistently across all input sources.
- This includes CLI flags (`--param`, `--role`, `--material`) and environment variables (`RITE_PARAM_*`, `RITE_ROLE_*`, `RITE_MATERIAL_*`).

## Interactive prompting

- Interactive prompts are enabled by default for interactive commands.
- Commands may provide explicit flags to disable prompting (for example `--no-prompt`).
