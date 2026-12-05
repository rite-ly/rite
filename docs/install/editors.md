# Editors

`rite-ls` is Rite's language server. In an editor, it reports what `rite check` reports while a
ceremony definition is being written. It also provides:

- completion and hover documentation for actions, fields, and references
- go to definition, find references, and the document outline
- highlighting of expressions and references
- step labels shown inline

The extensions start `rite-ls` for files named `*.rite.yaml`. They leave other YAML files alone.

## VS Code and JetBrains IDEs

The extensions bundle `rite-ls` for macOS (Apple silicon), Linux (amd64, arm64), and Windows
(amd64):

- VS Code: [Rite](https://marketplace.visualstudio.com/items?itemName=rite-ly.rite) on the Visual
  Studio Marketplace
- IntelliJ IDEA and the other JetBrains IDEs: [Rite Language](https://plugins.jetbrains.com/plugin/31139-rite-language)
  on the JetBrains Marketplace

Each extension can use a different `rite-ls` binary instead of the bundled one. Configure the
`rite.server.path` setting in VS Code or **Settings | Languages & Frameworks | Rite** in a
JetBrains IDE.

With an extension installed, do not also map the [ceremony JSON Schema](../schema/) to
`*.rite.yaml`. The editor would report each mistake twice.

## Other editors

Any editor with a language server client can run `rite-ls`. Each release attaches a binary for
each platform as `rite-ls-<version>-<platform>` (`.exe` on Windows) in the
[release files](https://github.com/rite-ly/rite/releases/latest). Put the binary on the `PATH` and
configure the editor to start it for `*.rite.yaml` files. The server speaks the Language Server
Protocol over standard input and output. It takes no arguments.
