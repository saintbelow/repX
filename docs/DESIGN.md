# Design system

repX looks the same in the GUI, the terminal and the website because all three
take their colours and shared parts from `design/`.

| File | Holds |
|---|---|
| `design/tokens.json` | every theme, palette and spring |
| `design/icons.json` | every icon: its lines, its tint, and the hue it has in the Colour set |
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
| Ops | a console for long shifts: graphite, hairlines, dense columns | Console, High contrast, Day shift |
| Modern | floating glass over slow silk | Graphite, Daylight, Harbor, Linen, High contrast, Nocturne |
| CRT | a colour terminal, with scanlines, bloom and box-drawn frames | Phosphor, Amber, Turbo, Arcade, Infrared, Paperwhite |
| Analog | a bench instrument, with lamps, engraved labels and needle gauges | Bench, Gunmetal, Bakelite, Cyanotype, Verdigris, Porcelain |

Ops is the default: Console when the system is dark, Day shift when it is light,
and High contrast when the system asks for more contrast, until a palette is chosen.

A **palette** is eighteen colours, named for what they mean:

| Colours | Used for |
|---|---|
| `bg` `panel` `raise` `hover` `sel` `line` | surfaces, from back to front, and borders |
| `text` `dim` | reading, and what matters less |
| `accent` `ink` `second` | the main action, text on it, and labels |
| `call` `jump` `ret` `str` `num` `kw` `note` | code: calls, branches, returns and errors, text, numbers, keywords, notes |

The same colour always means the same thing. A call is `call` in the listing, the
graph, the file map and the terminal.

Five **signal colours** are taken from the palette, and used only for their meaning:

| Signal | Is | Means |
|---|---|---|
| `--nominal` | `str` | done, within limits |
| `--caution` | `jump` | worth a look: a warning, high entropy, low coverage |
| `--alert` | `ret` | wrong, or a warning-level finding |
| `--live` | `call` | happening now: analysis running, a process running |
| `--selected` | `accent` | what is selected or focused |

Ops keeps `accent` for selection and focus alone. Nothing is coloured to decorate.

## Rules every palette passes

- Text has a contrast of 7:1, and every other colour that is read 4.5:1, on each
  surface it appears on.
- At least five of the meaningful colours have clearly different hues.
- No two syntax colours are close enough to confuse.

`tools/design.py` refuses to write a palette that breaks one and says which colour
and by how much.

## Ops: the console

Ops is built for hours of focused work, as an operations console is.

- **Grid.** Spacing comes in steps of 4 px, panels sit 4 px apart on the darkest
  surface, and every rule is a 1 px hairline. Corners are square or 1 to 3 px.
- **Type.** The interface is the system's sans; every address, number and byte is
  monospaced with tabular figures, at 11 to 13 px. Labels read as small capitals,
  tracked: `font-variant-caps` rather than `text-transform`, so the text itself, and
  what a screen reader or a test reads, keeps its case. No font is downloaded or
  bundled: the system's own sans and monospace are precise, and already on screen.
- **Surfaces.** `bg`, `panel` and `raise` are three tones of graphite, from back to
  front. Selection is `sel` with a 2 px `accent` edge.

### Around the desk

Two slim rows, the file's map, the desk and one status bar. `gui/ops.js` and
`gui/board.js` fill these in, in every theme:

- **The title row** has the menus, the open file, the five desks and the finder.
- **The desk** opens on the program: the program tree, symbol tree and types at the
  left, the listing beside the pseudo-C, and functions, strings, imports, references
  and bookmarks along the bottom. View ▸ Layout ▸ Layouts has whole arrangements like
  Ghidra's, IDA's and x64dbg's, then the ones the analyst saved.
- **The status bar**, along the bottom: the analysis state with its progress, where
  the file is read, its format and processor, functions found and named, references,
  how much of the code is in functions, warnings, the debugger's state, what was done
  last, and the function and address at the caret. A reading that changes counts up.
- **The overview board** is a window like any other, beside the listing (`0`): the
  file's facts and hashes, key readings, entropy across the file, a section map with
  each section's make-up, imports by capability, findings by severity, hidden strings
  and API hashes, constants, exceptions, signatures matched and the largest functions.
  Every card opens the window it summarizes.
- **Toolbars in context.** Only the groups of tools that apply to the view show:
  operands for code, data for bytes, the debugger while debugging. A tool that can't
  be used says why when pointed at, and to screen readers. Right-click the toolbar to
  choose its groups.
- **Idle panes.** A pane with nothing to show says what it will show, the command
  and key that fill it, and the places visited lately.

Nothing here invents a reading. Every number is the open file's or the session's,
and a card for something that doesn't apply to the file says so.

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

Ops's springs are critically damped and short, 138 ms and 92 ms, so nothing
overshoots, and its popups open without the liquid rim. Only what is live moves on
its own: the lamp and the scan of an analysis in progress, and the lamp of a running
process.

- **Change first, then move.** Update the page, then animate from where things
  were. Nothing may wait for an animation, least of all a debugger step.
- **Popups come from what opened them.** Use `attachPopup`, `openDialog` or `menu`
  with the button or point.
- **Hold still when asked.** With reduced motion, or with repX's own switch off,
  everything simply appears. Anything animated by hand must check `calm()`.
- Moving backgrounds stay dim enough to read over, and stop when out of sight.

## Sounds

Every sound is in `design/sounds.json`, for every theme. Nothing is recorded: the
browser makes each sound from a few numbers as it plays, so a sound costs a line of
text. A sound is a list of voices, each a wave (sine, square, triangle, sawtooth or
noise), a pitch that can glide, a length, a start, a loudness and optional filters.
`tools/design.py` refuses one that is too long, too loud or out of hearing, and one
that is missing for a theme; `[]` means that theme stays silent.

- **Each theme has a voice.** Ops gives short triangle-wave ticks. Modern ticks
  softly. CRT beeps like a PC speaker and seeks like a floppy drive. Analog clicks
  like relays and toggle switches.
- **On by default only where it belongs.** CRT and Analog start with sound on, Ops
  and Modern start quiet. The speaker in the menu bar mutes, and Options ▸ Sound
  sets it and the volume.
- **Controls sound by themselves.** Buttons, tabs, menus, check boxes, popups and
  messages play their sound without being wired one by one. Give an element
  `data-sound="name"` for another sound, or `data-sound=""` for none.
- **Events call `play("name")`.** The debugger plays `step`, `break` and `exit`, a
  patch plays `patch`, and so on.
- **Nothing buzzes.** One sound plays at most every 45 ms, so a held key ticks.
- Browsers allow sound only after a click or a key press, so nothing plays while
  a page loads. The design page plays every sound in every theme.

## The menu bar

`menuBar(host, menus)` in `design/menubar.js` builds the bar from a list of menus,
and each theme gives it a body: a flat strip for Ops, frosted glass for Modern, an
Amiga Workbench strip for CRT, an engraved panel for Analog. Every theme works the
same way:

- Once a menu is open, sliding along the bar opens the next one.
- Press, drag and let go chooses. The right button works on the bar too.
- F10 reaches the bar, Alt with a letter opens that menu, arrows move, a letter
  jumps to an item, Escape closes.
- The Help menu searches every command.
- On a Mac, shortcuts are written as ⌘, ⇧ and ⌥.

The name at the left is the application menu, as on a Mac: About, Appearance,
Theme, Sound, motion and the keyboard shortcuts.

`radialMenu(at, items, { title, note })` in `radial.js` is the radial menu. In the
workspace, right-clicking code opens a ring of eight at the pointer. In the listing,
from the top and going round: Rename, Comment, Follow, References, More, Breakpoint,
Back, Copy. In the pseudo-C the breakpoint's place is the variable's type.

- Pointing in a direction picks it, so with practice it is a flick: press, move, let
  go. A quick click leaves the ring open to click in.
- A dot on a segment means there is more of its kind. Rest on it, or go out past it,
  and a second ring opens: Comment has line end, repeatable, before, after, plate and
  function.
- The hub names what is pointed at and its shortcut. With nothing pointed at, it names
  the instruction and its address.
- More opens the full menu. The menu key and Shift with a right-click open it directly.
- Arrows go round, Space opens the second ring, Enter chooses, digits 1 to 8 choose at
  once, Escape goes back a level.
- An action that can't be done keeps its place, so the directions never move.

The ring is a solid thing. Each segment is drawn as a side, a face and an edge, and the
one pointed at rises. `shared.css` gives it each theme's material: cut metal in Ops,
glass in Modern, bright outlines in CRT, moulded keys around a turned knob in Analog.
Icons are centred by what is drawn, not by the 24-unit box they are drawn in.

The workspace itself follows a few rules. Panes are divided by hairlines, not
floating as cards. The toolbar is bare glyphs that light up on hover. Segmented
controls are compact with a neutral thumb. The accent colour marks what is selected or
focused, and nothing else. Keys are always in sight: in each tool's tip, in the
finder (Ctrl K, every command), in the idle panes and in the radial menu's hub. Focus
shows as a 1 px accent ring with a faint halo, 2 px in high contrast.

In the workspace, every command is written once in `app.js`, and the menu bar, the
toolbar and the finder are all made from that list.

## Add a palette

1. Copy one under its theme in `design/tokens.json` and change its name, label and
   colours.
2. Run `python3 tools/design.py` and fix what it reports.
3. Build. The palette is now in the picker, in `repx theme` and on the website.

## Writing components

- Use the colour names above, never a literal colour.
- Put a part in `shared.css` if both the GUI and the website need it.
- Check all four themes, light and dark, and with reduced motion and increased
  contrast.
- Labels may be shown in capitals, so wrap names from the program in `.exact`.
