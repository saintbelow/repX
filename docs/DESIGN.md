# Design system

repX looks the same in the GUI, the terminal and the website because all three
take their colours and shared parts from `design/`.

| File | Holds |
|---|---|
| `design/tokens.json` | every theme, palette and spring |
| `design/icons.json` | every icon, as two paths |
| `design/shared.css` | buttons, popups, lamps, gauges, fields and the theme picker |
| `design/liquid.js` | how things move, and popups, menus, tooltips and notices |
| `design/fluid.js` | the liquid behind opening screens |
| `design/theme.js` | choosing and remembering a theme |
| `tools/design.py` | checks the palettes and writes the files each interface uses |

The website's design page shows all of it, live, from the same files.

Edit those, then run `python3 tools/design.py`. The generated files say so at the
top; CI fails if they are out of date.

## Themes and palettes

A **theme** is a material: its shapes, type and texture.

| Theme | Material | Palettes |
|---|---|---|
| Modern | floating glass over slow silk | Graphite, Daylight, Harbor, Linen, High contrast, Nocturne |
| CRT | a colour terminal, with scanlines, bloom and box-drawn frames | Phosphor, Amber, Turbo, Arcade, Infrared, Paperwhite |
| Analog | a bench instrument, with lamps, engraved labels and needle gauges | Bench, Gunmetal, Bakelite, Cyanotype, Verdigris, Porcelain |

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

## Icons

Icons are drawn as strokes on a 24-unit grid, with a tinted shape behind. Each
theme sets the line: round for Modern, square for CRT, fine for Analog.

- In a page, write `<svg class="ic" data-ic="debug" viewBox="0 0 24 24"
  aria-hidden="true"></svg>`. `tools/design.py` fills in the paths and refuses a
  name that doesn't exist.
- In a script, call `icon("debug")`.
- An icon on its own needs a label; one beside a word stays hidden from screen
  readers.

## Motion

Things stretch toward where they are going and settle on a spring. `tokens.json`
gives each theme two springs, as stiffness and damping: `spring` for things that
arrive and `quick` for things that follow. `tools/design.py` turns them into CSS.

- **Change first, then move.** Update the page, then animate from where things
  were. Nothing may wait for an animation, least of all a debugger step.
- **Popups come from what opened them.** Use `attachPopup`, `openDialog` or `menu`
  with the button or point.
- **Hold still when asked.** With reduced motion, or with repX's own switch off,
  everything simply appears. Anything animated by hand must check `calm()`.
- Moving backgrounds stay dim enough to read over, and stop when out of sight.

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
