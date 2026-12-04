# Errors and retries

A step failure during `rite run` is classified as transient or fatal. The `retry` field constrains
retries.

## When a step fails

A failure is classified by its nature:

- **Transient:** The environment is not ready (for example, a token is absent, a cable is loose,
  or a PIN is required). The run pauses and prompts the operator to **Retry** or **Abort**.
- **Fatal:** A verification mismatch, broken definition, or blocked device stops the run. A fatal
  failure is never retried. Rerunning a failed verification would be tampering, not recovery.

The transcript records every failed attempt as a `step_attempt_failed` fact, making retries
auditable. For example, attempt 1 fails, the operator chooses retry, and attempt 2 succeeds.

A step is never retried after producing evidence, such as an artifact, a backend operation, or a
drawn random value. After a side effect, rerunning is not safe, so the failure becomes fatal even
if its cause was transient.

## Retriability by failure type

The same action can fail in either way, depending on what goes wrong. A step is not statically
classified as retriable or not retriable:

- Steps that interact with hardware or the environment, such as a token, a TPM, or a PIN, can
  encounter transient failures and prompt for retry.
- Pure-logic and software steps, such as `confirm`, `check_value`, and software-key operations,
  generally fail fatally. Their failures are results, not conditions, so they are not retried.

Every step uses the safe default: prompt on a transient failure. The `retry` field constrains that
default; it does not enable retry:

- `retry: never` forbids the prompt on any step.
- `retry: { attempts: <n> }` limits retries only if a transient failure occurs. It has no effect
  on a step that can fail only fatally.
- A fatal failure ignores `retry` and stops the run. A verification cannot be retried until it
  passes. The runtime classifies failures through its error types, and a ceremony author cannot
  mark a mismatch retriable.

## Retry limits

By default, a transient failure prompts the operator without a limit. The `retry` field constrains
that behavior per step:

```yaml
backends:
  yubikey:
    provider: yubikey

credentials:
  card_pin:
    backend: yubikey
    grants: user
    source: entered

steps:
  # If the card is absent or a cable is loose, the operator can reseat it and
  # retry, up to a hard cap. Exhausting the cap fails the ceremony.
  read_signing_cert:
    action: piv_read_certificate
    backend: yubikey
    with:
      slot: "9c"
    creates: signing_cert
    retry: { attempts: 3 }

  # Forbid retries where repeated attempts are themselves security-relevant
  # (for example PIN entry against a hardware token).
  unlock_token:
    action: authenticate
    backend: yubikey
    reads:
      credential: ${credential.card_pin}
    retry: never
```

Omitting `retry` gives the default of prompting without a limit. `attempts` must be at least 1.
Set `retry` to `never` to forbid retries entirely.

In non-interactive runs (`rite run --frontend headless` and dry runs), the retry prompt resolves to
abort, so a deterministic failure does not loop forever.
