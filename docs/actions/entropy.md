# Entropy

`gather_entropy` asks the step's role holder to enter a contribution to the ceremony entropy
source. See [Randomness](../evidence/randomness.md) for the source, contributions, and what
`rite verify` re-checks.

## `gather_entropy`

`gather_entropy` records a participant's contribution to the ceremony entropy source.

- **Reads:** none.
- **Parameters:** `instruction`, optional text shown to the role holder at the prompt. Defaults
  to "Generate a random value, for example roll a die 10 times and type the result."
- **Creates:** none.
- **Backends:** none.
- **Transcript:**
  - A restricted `prompt_answered` fact recording the prompt and the value typed.
  - A public `entropy_contributed` fact recording the step, the new epoch, and the contribution
    verbatim.

```yaml
roll_dice:
  action: gather_entropy
  role: ${role.operator}
  with:
    instruction: "Roll a die 10 times and enter the results in order (for example: 3 1 6 4 2 5 2 6 1 4)."
```

The role holder enters a free-form value. It must not be empty or blank. Rite accepts any other
value and does not judge its quality. Rite folds the accepted value verbatim as UTF-8 text. The
contribution is public and must not contain a secret.

Put the contribution method in `instruction`, such as the dice to roll or a specific device to
use. The terminal shows the instruction at the prompt. `rite script` lists `instruction` among
the step's parameters only when the definition sets it. To show the method as prose in the
printed script, put it in the step's `description`.

Place `gather_entropy` before the steps whose drawn values the contribution should affect. Each
contribution advances the epoch, so several `gather_entropy` steps can add contributions, for
example one for each role holder. A contribution affects only later draws. See
[Randomness](../evidence/randomness.md).

A contribution makes later drawn values depend on an input participants saw entered and recorded.
It does not affect keys or other backend randomness.

Once the runtime records the contribution, it never retries the step. A contribution is evidence,
like a drawn value. See [Errors and retries](../writing/error-handling.md).

Under `--frontend headless`, the prompt is answered with a fixed placeholder. A real run with
that frontend therefore records the placeholder as its contribution.
