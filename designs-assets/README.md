# designs-assets

Presentation data for repX's terminal UI — kept out of the Rust source so the
look can be retuned without recompiling logic. `repx-cli/src/design.rs` loads
these at build time via `include_str!`, so the binary stays self-contained.

| File | Purpose |
|---|---|
| `banner.txt`  | ASCII logo shown by `repx banner` and at the top of reports. |
| `spinner.txt` | Braille spinner frames, one per line, for progress animation. |
| `palette.txt` | Named ANSI SGR color codes (`name=code`), one per line. |

Conventions:
- Everything is UTF-8. The banner uses box-drawing glyphs; the spinner uses
  Braille. Terminals without them still get readable output.
- Color is suppressed automatically when `NO_COLOR` is set or stdout is not a
  TTY, so piped/redirected output stays clean (see `design.rs`).
- Add new palette entries as `name=code`; unknown names simply render uncolored.
