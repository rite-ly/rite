# Runtime and frontend architecture

Rite runs each ceremony as a conversation between two threads:

- **Executor thread**, walks the resolved plan, calls action handlers,
  records every transcript-worthy fact synchronously to disk.
- **Frontend thread**, renders the ceremony to a human (TUI, console,
  or headless driver) and sends commands back.

They speak through two crossbeam channels and share nothing else.

```mermaid
flowchart LR
    subgraph Frontend["Frontend thread"]
        ui[UI]
    end
    subgraph Executor["Executor thread"]
        reporter[Reporter]
        actions[Action handlers]
        sink[TranscriptSink]
        actions -- fact / log --> reporter
        reporter -- record --> sink
    end
    Executor -- ExecEvent --> Frontend
    Frontend -- UiCommand --> Executor
```

## The protocol

The protocol is the audit surface. Everything the runtime sends to a
frontend is an [`ExecEvent`]; everything a frontend sends back is a
[`UiCommand`].

### `ExecEvent`

| Variant                     | Direction          | Carried in transcript?                       | Purpose                                                               |
|-----------------------------|--------------------|----------------------------------------------|-----------------------------------------------------------------------|
| `Fact(StepFact)`            | runtime → frontend | yes, written *before* the event is forwarded | Durable record of something that happened.                            |
| `Signal(UiSignal)`          | runtime → frontend | no                                           | Transient UI hint (log line, progress).                               |
| `AwaitPrompt { … }`         | runtime → frontend | no (the answer becomes a fact)               | Block until the operator answers.                                     |
| `Finalized { fingerprint }` | runtime → frontend | no (out-of-band)                             | Sent after the terminal fact so frontends can display the chain head. |

### Data flow: facts vs signals vs out-of-band evidence

Two questions decide how any piece of information moves through the system:
*who produces it* (a ceremony action, or the tool gathering something
ambiently) and *is it evidence* (recorded, or ephemeral). That gives four
positions:

|                     | Recorded (evidence)                                                                    | Ephemeral (UI only)                                                     |
|---------------------|----------------------------------------------------------------------------------------|-------------------------------------------------------------------------|
| **Ceremony-driven** | `StepFact` from an action (`machine_info`, key generation, attestation)                | an action's own `UiSignal` for live step feedback (`Progress`)          |
| **Tool-driven**     | out-of-band artifact + an anchoring `ArtifactWritten` fact (future background capture) | `UiSignal` (`CeremonyOverview`, `SystemInfo`, `Environment`, `LogLine`) |

Four rules keep this stable as the protocol grows:

1. **Transcript = facts = actions.** Anything auditable is a `StepFact`
   produced by an action in the plan. The only exception is the runner's own
   lifecycle facts (`CeremonyStarted` / `CeremonyCompleted` / `CeremonyFailed`,
   the step/act boundaries, `PlatformRecorded` and the opening and closing
   `NetworkStateRecorded`): the small core run-metadata set.
2. **Signals are ephemeral and droppable.** A frontend that ignores every
   `UiSignal` still produces a correct transcript and outcome (this is why
   `console` and `headless` ignore most of them). Never make correctness
   depend on a signal.
3. **A checkpoint is an action, not a promoted signal.** To put something in
   the transcript, emit a `StepFact` from an action; it may *also* emit a
   signal for live display. A signal is never silently promoted into the
   transcript.
4. **Background evidence anchors by hash.** Continuous capture (not yet
   implemented) lives outside the JSONL; the transcript carries only the
   content-hash fact, sealed at stop time.

`UiSignal` variants fall into three sub-families, so new ones have an obvious
home: *narration* (`LogLine`, `Progress`), *one-shot structured* (a single
snapshot at ceremony start, `CeremonyOverview` and `SystemInfo`), and
*re-emittable structured* (state the runtime may resend during the run;
`Environment`, which a frontend replaces wholesale on each emission).

### `StepFact`

Every variant of `StepFact` is what would convince a future auditor that
the step happened the way the transcript claims. The kinds, their levels and their wire form are
in [the transcript format](../evidence/transcript-format.md#facts); each fact carries one kind of
information, so it has one level.

Action handlers emit the facts about their own work (`BackendOperation`, `AttestationRecorded`,
`MachineInfoRecorded`, `WrapRecipientRecorded`, `EntropyContributed`, `EntropyDrawn`). The
executor emits the rest at the corresponding lifecycle boundary.

The wire form of every fact is published as a JSON Schema in [`docs/schema/`](../schema/README.md),
generated from these types by the tests of `rite-model`. A change to a fact changes the
committed schema, and the tests say how to regenerate it.

### `UiCommand`

| Variant                                  | Purpose                                               |
|------------------------------------------|-------------------------------------------------------|
| `PromptResponse { prompt_id, response }` | Answer a pending `AwaitPrompt`.                       |
| `LogDeviation { text }`                  | Record an operator deviation at any time.             |
| `Abort`                                  | Request the runtime to unwind at the next safe point. |

## Reporter

Action handlers do not touch the channels or the transcript directly.
They receive a `&mut Reporter<'_>` and call:

```rust
reporter.backend_operation("sign_data", inputs, outputs, fingerprint)?; // durable
reporter.fact(StepFact::AttestationRecorded { … })?;  // durable
reporter.log(Icon::Spinner, "signing…")?;             // UI-only
reporter.progress("verifying", Some(0.42))?;          // UI-only
let response = reporter.prompt(&Prompt::Confirm { … })?;
reporter.check_abort()?;
```

Cooperative cancellation works through `check_abort`, which non-blockingly
drains the command channel and returns `ActionError::Aborted` if an
abort is queued. While a prompt is in flight, the reporter also folds in
any deviation and abort commands so neither blocks waiting for the next
step boundary.

## Transcript sink

The runtime owns one transcript sink for the duration of a run. The
trait is small:

```rust
pub trait TranscriptSink: Send {
    fn begin(&mut self, header: &TranscriptHeader) -> io::Result<()>;
    fn record(&mut self, at: EventTime, level: Level, fact: &StepFact) -> io::Result<()>;
    fn finalize(&mut self) -> io::Result<TranscriptFingerprint>;
}
```

The default implementation, `JsonlFileSink`, writes one line per fact
and `fsync`s before returning, so a fact the executor has moved past
cannot be lost to a subsequent crash or power loss.

`begin` writes the header line, `record` one fact line at the level the executor chose, and
`finalize` returns the `chain` of the last line, the fingerprint. The line layout, the levels and
the commitment chain are specified in [the transcript format](../evidence/transcript-format.md); the
construction is in `rite_model::commitment`. Two properties of the sink:

- The chain advances only after a line is persisted, so a failed write leaves the in-memory chain
  where the file is.
- `record` refuses a level the header does not declare, since a reader would refuse the line.

`at` is the wall-clock time the executor supplied, the single timestamp of every fact. A
timestamp that is data rather than record time (an RFC 3161 token, an observed clock) is a field
on its fact.

## Frontend architecture (TEA)

`rite-tui` is shaped as the Elm Architecture extended with a `Cmd` list.
Three rules:

1. **`Model`** is the only mutable state.
2. **`update(model, msg) → Vec<Cmd>`** is the only function allowed to
   mutate the model. It is pure: no I/O, no threads, no channels.
3. **`view(model, frame)`** is the only place rendering happens. Also
   pure: it never mutates state.

`Msg` is the entire UI-transition audit surface:

```rust
pub enum Msg {
    Key(KeyEvent),
    Resize { cols: u16, rows: u16 },
    Mouse(MouseEvent),
    Tick,
    Exec(ExecEvent),
    Quit,
}
```

`Cmd` is the entire side-effect surface:

```rust
pub enum Cmd {
    SendCommand(UiCommand),
    Quit,
}
```

The main loop merges three message sources into the `msg_rx` channel:

- a thread polling `crossterm` for input (keys, resize, mouse)
- a tick thread for spinner animation
- a forwarder that translates `ExecEvent` from the runtime channel into
  `Msg::Exec(...)`

Each iteration calls `update` once, interprets the returned `Cmd`s
(sending to the runtime, quitting), and redraws.

### `Screen`

```rust
pub enum Screen {
    Step { tab: StepTab },
    DeviationModal { input: String },
    AbortConfirm,
    Completed { fingerprint: Option<String> },
    Failed { reason: String },
}
```

There is exactly one `Screen` active at any moment, the borrow checker
enforces that we can never sit "in a modal over a different modal."

## Drivers

Three frontends consume the same protocol:

- **`rite-tui`**, interactive TEA application built on `ratatui`.
- **`rite::console`**, straight-line stdin/stdout driver. Reference
  implementation of the protocol; the smallest viable frontend.
- **`rite::headless`**, auto-answers prompts per a defaults policy
  (yes for confirms, the expected string for literals, ack for
  continues, fail-fast for free-form text and secrets). Used for CI
  smoke tests.

`rite run --frontend=tui|console|headless` selects between them; the
default is `tui` when stdout is a TTY and the `tui` feature is built in.

## Lifecycle of a run

```mermaid
sequenceDiagram
    participant CLI as rite
    participant RT as rite-runtime<br/>(executor thread)
    participant FE as Frontend<br/>

    CLI->>CLI: resolve & validate YAML
    CLI->>CLI: build ActionRegistry,<br/>create JsonlFileSink
    CLI->>RT: spawn executor thread
    CLI->>FE: run frontend

    RT->>FE: ExecEvent::Fact(CeremonyStarted)
    loop per step
        RT->>FE: ExecEvent::Fact(StepStarted)
        RT->>FE: ExecEvent::Signal(LogLine / Progress)
        RT->>FE: ExecEvent::AwaitPrompt
        FE-->>RT: UiCommand::PromptResponse
        RT->>FE: ExecEvent::Fact(PromptAnswered)
        RT->>FE: ExecEvent::Fact(StepCompleted)
    end
    RT->>FE: ExecEvent::Fact(CeremonyCompleted)
    RT->>FE: ExecEvent::Finalized { fingerprint }

    CLI->>RT: join executor
    CLI->>CLI: print summary & exit
```

A panic on the frontend thread closes the channel; the executor sees
the disconnect and unwinds with a `CeremonyFailed` fact recorded to
disk. A panic on the executor thread fails the join handle; the frontend
exits cleanly and the CLI prints a diagnostic.

[`ExecEvent`]: ../../crates/rite-runtime/src/protocol.rs
[`UiCommand`]: ../../crates/rite-runtime/src/protocol.rs
