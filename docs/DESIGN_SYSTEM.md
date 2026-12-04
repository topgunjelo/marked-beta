# Design system

All colours live in `app/ui/theme.py` as two `Tokens` sets. The stylesheet is generated from them,
and components only reference roles (`role="caption"`, `primary=true`, `panel=true`), never hex values.

## Investigation workspace

In Investigate, place **Last lock to unlock** beside the other period presets and wrap them when space is tight. Keep the selected time range above the results. Simple shows the activity count, first coverage gap and findings before the full narrative and source breakdown. Both disclosure buttons support the keyboard. Advanced opens the technical breakdown directly. Save and export act on the reviewed period and disable when the date fields change.

## Colour

| Token | Dark (approved) | Light (approved) | Use |
|---|---|---|---|
| bg | `#111215` | `#F5F5F7` | window and sidebar |
| surface | `#1D1E22` | `#FFFFFF` | panels, tables, inputs |
| border / selected | `#303137` | `#E5E5E7` / `#E8E8ED` | hairlines, selected rows, button and field outlines |
| border_hover | `#4A4B52` | `#CDCDD2` | outlined controls on hover and press (reuses the scrollbar greys; no new colour) |
| text | `#F5F5F7` | `#1D1D1F` | primary text, primary button fill |
| text2 | `#85858B` | `#6E6E73` | secondary text |
| text3 | `#5D5E64` | `#A1A1A6` | tertiary notes, placeholders |
| hover / pressed | `#26272C` / `#2B2C31` | `#EDEDF0` / `#E3E3E8` | interaction feedback |
| warning | `#C8A560` | `#8A6516` | *Review* severity, permission problems |
| error | `#D57B72` | `#B03A2E` | *Important* severity, failures, destructive buttons |

Light mode is tuned separately, not inverted: white surfaces on a grey ground, a darker focus ring
and darker muted colours to keep contrast on white. Colour is only used for state. The primary button
is the text colour itself.

## Type

- **Instrument Sans** (Regular 400, Medium 500, SemiBold 600). The three static instances were
  generated from the official variable font with fontTools, because reportlab cannot embed variable
  fonts. Used for the wordmark, navigation, headings, body and controls.
- **IBM Plex Mono** (Regular, Medium). Used only for timestamps, event IDs, record IDs, hashes, UIDs and
  raw event data.
- Scale: title 22 px/600, section 15 px/600, subsection 13 px/600, body 13 px, caption 12 px, figures
  26 px/500.
- Fallbacks: Segoe UI Variable / Segoe UI and Cascadia Mono / Consolas.

## Brand name

Use **Marked** in window titles, menus, installer text and prose. The painted wordmark and monogram use lowercase. Evidence identifiers and paths keep their original spelling.

## Wordmark

The approved artwork joins a cursive lowercase m to the Instrument Sans Medium letters arked. The sidebar, welcome guide and splash paint resolution-aware images from `app/ui/assets/branding`. PDF documents use a flat typographic heading for print.

At rest, the rail shows a white cursive m in Dark and a black one in Light on the sidebar background. A keyboard focus ring makes the expand action visible. The executable, installer, taskbar and tray share a fixed dark icon tile.

### Copy protection (UI only)

The wordmark and monogram are custom-painted widgets. They have no selectable text, no
context menu (`PreventContextMenu`), no drag source and no drop target, and `Ctrl+C` does nothing on them.
Copying text anywhere else works normally. This only prevents accidental copying in the interface: a
screenshot or the app's resources can always reproduce the logo.

## Buttons

There are two kinds of button, both defined once in `theme.stylesheet()` and created with
`widgets.button()`:

| Kind | Look | Use |
|---|---|---|
| Primary | filled with the text colour (`primary_bg`), no outline of its own | the one main action of an area: *Investigate*, *Create report*, *New case*, *Continue*, *Try again* |
| Outlined secondary | `surface` fill, 1 px `border` outline, 7 px radius, `text` label; on hover the fill becomes `hover` and the outline `border_hover`; pressed uses `pressed`; disabled keeps the outline with `text3` | every other action, including *Open data folder*, *Copy details*, the Investigate period presets, *Back* and *Quit* |

- There is no borderless text button any more. 0.1.2's `quiet` style (transparent, grey text) made
  actions such as *Open data folder* look like captions until hovered; it was removed, and
  `button()` no longer accepts `quiet`.
- `danger=True` only changes the label to the `error` colour; the outline stays, as on the Delete
  buttons. `compact=True` tightens the padding (4 × 10 px) for dense rows such as the inspector actions,
  the sidebar *Start / Stop* and finding rows.
- Segmented controls (*System / Light / Dark*, *Simple / Advanced*) are outlined buttons joined
  edge to edge; the chosen one gets the `selected` fill.
- Links: the only underlined links are real web addresses inside text (palette `Link` colour). Navigation
  such as *Details and permissions* is an outlined button.
- Every button gets a pointing-hand cursor, keyboard focus (`StrongFocus`), a visible
  `:focus-visible` outline in the `focus` colour, and an accessible name (its label, or an explicit name
  where the label alone is ambiguous, such as *Investigate: 6 wrong passwords in a row for alex*).
- `tests/ui/test_simple_mode_ui.py` renders every push button in the window and its dialogs, in both
  themes, and checks that outlined ones have a visible edge and primary ones the primary fill.

## Fields

- Number fields are `NumberBox`. Their width comes from font metrics: the widest allowed value, 8 px
  inner margins on each side, the borders and one spare digit for the caret. They grow with Windows text
  scaling and never need a guessed pixel width. The unit is a separate label after the field
  (`5` *failures*, `60` *seconds*), never a suffix inside it.
- Date and time fields are `DateTimeBox`, with the same inner margins. (Qt's stylesheet padding does
  not reach the edit area of spin and date boxes, which is why 0.1.2's text touched the left border.)
- Filter drop-downs are `FilterCombo`: wide enough for their longest option when there is room, and
  each option has a tooltip with its full text.

## Simple and Advanced

Marked has two detail levels (*Settings > How much detail*). Simple is the default. The choice applies
at once to every open screen, keeps the current page, selection, scroll position and anything being
typed, and is remembered. Advanced also offers field-by-field comparison. Collection, storage, hashes, rules, the stored
case summary and the JSON and CSV exports are identical in both modes. A PDF made in Simple mode adds an
*In plain words* block at the top; every technical section is still there.

| Today (kept in Advanced) | Simple |
|---|---|
| Authentication / Sign-in & lock / Process / Device | Sign-ins / Sign-in, lock and unlock / Programs started / USB drives and devices |
| Power & startup / Service / Audit log | Power, sleep and restarts / New background programs / Activity history cleared |
| Background activity | Routine Windows activity |
| Severity Info / Low / Review / Important | Normal / Worth a look / Check this / Important |
| Evidence coverage Broad / Partial / Limited | How complete is this picture: Good / Some gaps / Big gaps |
| Collect now | Check for new activity |
| Records | Events, activity |
| Windows Security log, System log, … | Windows sign-in records, Windows system records, … |
| R001 Repeated failed sign-ins | Several failed sign-in attempts, with the threshold as a sentence |

What Simple mode changes:

- **Words.** `app/forensics/plain_language.py` holds all of it. `describe(event)` writes one calm sentence
  for every record type the normalizer produces, from the stored provider, event ID and fields
  ("Someone tried to sign in as alex with the wrong password"); `explain(event)` says what it means and
  what it cannot tell you; `finding_title` / `finding_explanation` / `finding_limits` reword each rule's
  findings and keep their limits; `plain_text` rewrites investigation summaries, gaps and coverage
  notes, including those stored in older cases. If something has no plain wording, the technical text is
  shown rather than nothing.
- **Visibility.** The Timeline hides the event ID column (searching for an ID still works, and plain
  words such as "woke" or "usb drive" also find the technical records). The inspector leads with *What
  happened*, *When*, *Which account*, *What this means* and *What it can't tell you*; event ID,
  provider, channel, record ID, parsed fields, raw XML, Event UID and SHA-256 are one click away behind
  *Show technical details*. Settings shows rules as sentences with the numbers inline.
- **Tone.** Short, sentence case, active voice, no exclamation marks, no scare words. Every finding still
  says what it cannot prove.

Advanced users can select two Timeline records and compare their metadata and parsed fields. The comparison initially shows differences. Source entries have separate lines for identity and status, coverage, and retained history. Permission and setup instructions open under the affected source.

## Layout

- Sidebar 208 px: wordmark and a collapse button, five destinations with 16 px outline icons,
  monitoring status, then Settings. Collapsed it is a 58 px icon rail with all destinations, including Settings. The monogram is the
  button that reopens it (accessible name *Expand sidebar*). `Ctrl+\` toggles it. The choice is
  remembered, and windows narrower than 1000 px collapse it automatically until they are widened again
  (1080 px). Collapsing never touches the pages, so the current page, scroll position, selection and
  unsaved text stay as they were.
- Icons are drawn for marked (`app/ui/components/icons.py`): a 16-unit grid, 1.4 px stroke, round caps
  and joins, no fills. Inactive items use `text2`. The active page gets the `selected` background and
  `text` ink, so the icons stay light.
- Pages use 28 px side margins. Settings and Reports sit in a capped column (880 / 1100 px).
- Data views use real tables (30 px rows, hairline separators, mono timestamps) beside an evidence
  inspector, not card grids. Overview uses one quiet figures strip with vertical hairlines.
- Narrow embedded tables (Investigate, Cases) hide Category and Source, which the inspector shows.
  The Simple timeline does the same when its list is narrower than 560 px.
- Rows that can run out of room wrap instead of clipping (`FlowLayout`): the Settings rule sentences,
  source status lines, the Investigate records bar and coverage lines. In windows too narrow for the
  search field and all four filters, the Timeline filters move to their own line. The Investigate
  period presets sit on their own line under the dates.
- The narrowest window is 880 × 640 (the minimum height shrinks on small screens). Every screen is
  checked there in both modes and themes (`scripts/screenshots.py --demo --narrow`).

## Motion

There is almost none, on purpose. Navigation, filtering and selection happen hundreds of times a
session, and following the Emil Kowalski guidance they are instant. Collapsing the sidebar is instant
too: it can be triggered from the keyboard, and animating width would re-lay out every page each frame.
Native dialogs and tray balloons use Windows' own animations. There are no spinners: long work shows a
2 px indeterminate bar with a plain status sentence.

The one designed motion is the startup splash. The logo's opacity goes from 0 to 1 over 240 ms on
`cubic-bezier(0.23, 1, 0.32, 1)`, the strong ease-out curve for entrances. It runs once per launch and
never on navigation. The window replaces the splash as soon as it is built, even mid-fade; there is no
minimum display time. If the wait passes 1.2 s, a single line explains it. With Windows' *Animation
effects* turned off (or `MARKED_REDUCED_MOTION=1`), the logo appears without a fade.

## Accessibility

- Visible focus border on every input, button and table (`:focus-visible`).
- Keyboard: Ctrl+1–5 pages, Ctrl+, settings, Ctrl+\ sidebar, Ctrl+I investigate, Ctrl+F search,
  Ctrl+B bookmark, Ctrl+N new case, Ctrl+Enter run investigation, F5 collect, Ctrl+Q quit. Sidebar
  controls activate with Space or Enter. Hidden sidebar items leave the tab order. Focus moves to the
  monogram when the sidebar collapses, and back to the current page's item when it reopens. The focus
  ring shows for keyboard focus only.
- Accessible names on tables, inputs, number fields (for example *Several failed sign-in attempts:
  Number of failed sign-ins*), filters and notes. Severity is never shown by colour alone: the inspector
  and tooltips name it.
- High-DPI: pass-through scale-factor rounding.
