# Features of each part

A part of the workspace that keeps to files of its own lists its features here, so
that two people can add windows without editing the same lists. `tools/design.py`
reads these after `commands.json` and `features.txt`, and checks them the same way:
a feature is ready only if the test it names exists.

- `NAME.json`: an array of commands, one to a line, with the fields `commands.json`
  uses: `id`, `name`, `menu` (`Edit/References`), `icon`, `test`, `m` (what Ghidra,
  IDA or x64dbg call it), and where they fit `k`, `ida`, `ghidra` and `x64` (keys),
  `tb` (a toolbar), `ctx` (context menus), `sep` (a line above it) and `on` (it has a
  tick). A window's command is `p.` and the window's id.
- `NAME.txt`: other features, as `features.txt` has them:
  `area | name | test:RUST_TEST or gui:SCENARIO | what it mirrors`.

The rest of a part is `crates/repx-cli/gui/NAME.js`, listed in `gui/parts.js` and
in `ASSETS` in `src/gui.rs`; a module in `crates/repx-assist/src/workbench/`, listed
in `PARTS` in `workbench.rs`; and `tools/gui/NAME.mjs`, its scenarios.
