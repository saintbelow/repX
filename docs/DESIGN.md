# Design system

repX looks the same in the GUI, the terminal and the website because all three
take their colours and shared parts from `design/`.

| File | Holds |
|---|---|
| `design/tokens.json` | every theme and palette |
| `design/shared.css` | buttons, lamps, gauges, fields and the theme picker |
| `design/theme.js` | choosing and remembering a theme |
| `tools/design.py` | checks the palettes and writes the files each interface uses |

Edit those, then run `python3 tools/design.py`. The generated files say so at the
top; CI fails if they are out of date.

## Themes and palettes

A **theme** is a material: its shapes, type and texture.

| Theme | Material | Palettes |
|---|---|---|
| Modern | flat and quiet; colour is kept for meaning | Graphite, Daylight, Harbor, Linen, High contrast |
| CRT | a colour terminal, with scanlines, bloom and box-drawn frames | Phosphor, Amber, Turbo, Arcade |
| Analog | a bench instrument, with lamps, engraved labels and needle gauges | Bench, Gunmetal, Bakelite, Cyanotype |

A **palette** is eighteen colours, named for what they mean:

| Colours | Used for |
|---|---|
| `bg` `panel` `raise` `hover` `sel` `line` | surfaces, from back to front, and borders |
| `text` `dim` | reading, and what matters less |
| `accent` `ink` `second` | the main action, text on it, and labels |
| `call` `jump` `ret` `str` `num` `kw` `note` | code: calls, branches, returns and errors, text, numbers, keywords, notes |

The same colour always means the same thing. A call is `call` in the listing, the
graph, the file map and the terminal.

## Rules every palette passes

- Text has a contrast of 7:1, and every other colour that is read 4.5:1, on each
  surface it appears on.
- At least five of the meaningful colours have clearly different hues.
- No two syntax colours are close enough to confuse.

`tools/design.py` refuses to write a palette that breaks one and says which colour
and by how much.

## Add a palette

1. Copy one under its theme in `design/tokens.json` and change its name, label and
   colours.
2. Run `python3 tools/design.py` and fix what it reports.
3. Build. The palette is now in the picker, in `repx theme` and on the website.

## Writing components

- Use the colour names above, never a literal colour.
- Put a part in `shared.css` if both the GUI and the website need it.
- Check all three themes, light and dark, and with reduced motion and increased
  contrast.
- Labels may be shown in capitals, so wrap names from the program in `.exact`.
