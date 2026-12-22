# Terminal design assets

Art and colors for repX's command-line output. They are built into the binary by
`crates/repx-cli/src/design.rs`.

| File | Contents |
|---|---|
| `banner.txt` | The logo shown by `repx banner` and `repx help` |
| `spinner.txt` | Progress animation, one frame per line |
| `palette.txt` | Named colors as `name=code` (ANSI SGR), one per line |

- Files are UTF-8. The banner uses box-drawing characters, the spinner Braille.
- Color is off when `NO_COLOR` is set or the output isn't a terminal.
- An unknown color name prints without color.
