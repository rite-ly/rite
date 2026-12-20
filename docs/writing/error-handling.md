# Errors and retries

A step failure during `rite run` is transient or fatal. The `retry` field constrains retries.

## When a step fails

The cause determines how the runtime classifies a failure:

- **Transient:** The environment is not ready, such as when a token is absent, a cable is loose,
  or a PIN is required. The run pauses and prompts the operator to **Retry** or **Abort**.
- **Fatal:** A verification mismatch, broken definition, or blocked device stops the run. The
  runtime never retries a fatal failure. Rerunning a failed verification would be tampering, not
  recovery.

The transcript records each failed attempt as a `step_attempt_failed` fact. This makes retries
auditable. For example, attempt 1 can fail, the operator can choose retry, and attempt 2 can
succeed.

The runtime never retries a step after the step produces evidence, such as an artifact, a backend
operation, or a drawn random value. Rerunning after a side effect is not safe. The runtime
therefore treats the failure as fatal, even when its cause is transient.

## Retriability by failure type

The same action can fail transiently or fatally, depending on the cause. The runtime does not
statically classify a step as retriable or not retriable:

- Steps that interact with hardware or the environment, such as a token, a TPM, or a PIN, can
  encounter transient failures and prompt for retry.
- Pure-logic and software steps, such as `confirm`, `check_value`, and software-key operations,
  generally fail fatally. Their failures are results, not conditions, so the runtime does not
  retry them.

Every step uses the safe default: prompt after a transient failure. The `retry` field constrains
that default; it does not enable retries:

- `retry: never` forbids the prompt on any step.
- `retry: { attempts: <n> }` limits retries only after a transient failure. It has no effect on a
  step that can fail only fatally.
- A fatal failure ignores `retry` and stops the run. The runtime cannot retry a verification
  until it passes. The runtime classifies failures through its error types, and the ceremony
  author cannot mark a mismatch as retriable.

## Retry limits

By default, a transient failure prompts the operator without a limit. The `retry` field
constrains this behavior for each step:

```yaml
backends:
  yubikey:
    provider: yubikey

credentials:
  card_pin:
    backend: yubikey
    grants: [use_keys]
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

Omitting `retry` prompts without a limit after a transient failure. Set `attempts` to at least 1.
Set `retry` to `never` to forbid retries entirely.

In non-interactive runs (`rite run --frontend headless` and dry runs), the retry prompt resolves
to abort. A deterministic failure therefore does not loop forever.
