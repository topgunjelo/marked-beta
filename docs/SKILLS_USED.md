# Skills used

The November 2026 follow-up applied **ponytail-audit** to storage, elevated collection, session tracking, export verification and release risks. **ui-ux-pro-max** informed keyboard operation, placement of period controls and feedback after saving. **break-ui** informed fixture checks for mixed scripts, literal markup, long identifiers, narrow layouts, missing boundaries and empty findings. The existing Qt demo renderer supplied the visual test data.

The Claude Code skills installed in `~/.claude/skills` were listed (about 90). These are the ones whose
`SKILL.md` was actually opened and read, and what each changed.

| Skill | Read | Applied | Effect on marked |
|---|---|---|---|
| **apple-design** | Full | Yes | Restraint and the eight principles (purpose, agency, familiarity, craft); size-specific tracking (the wordmark is tightened at 97.5 %); tight leading on headings; confirmation dialogs only for destructive, irreversible actions (delete history, delete cases, delete case). Spring/gesture guidance did not apply: marked has no drag interactions. |
| **frontend-design** | Full | Yes | The approved palette was used exactly, since the brief pins it. On the free axes it steered away from the listed AI tells: no all-caps eyebrow labels, no "A · B · C" metadata strings (a PDF line that used middle dots was rewritten), no "→" in buttons, no identical card grids. Copy follows its writing rules: specific action labels ("Create report", "Save as case"), errors that say what happened and how to fix it, empty states that invite an action. |
| **emil-design-eng** | First ~140 lines (philosophy, animation decision framework, easing and duration tables) | Yes | Its frequency table decided the motion policy: navigation, filtering and selection are used constantly, so they are instant. No decorative animation was added. |
| **ui-ux-pro-max** | First ~120 lines (priority table, workflow) | Partly | Its priority list became the checklist: visible focus states, no colour-only meaning (severity is also named), labels on inputs, accessible names on tables. Its `--design-system` generator was **not** run, because the brief already fixes palette and typography. |
| **ponytail** | Full | Yes | Few dependencies (PySide6, pywin32, reportlab; fontTools only at build time). No speculative abstractions. One repository class, plain dataclasses. |
| **verification-before-completion** | Full | Yes | Every claim in TESTING.md and BUILD_AND_RELEASE.md comes from a command run in the session. Unverified parts (installer, Security/Sysmon schemas on a configured machine, code signing) are labelled as such. |
| **tdd** | Full | Partly | Tests sit at public seams (parser, normalizer, rules, repository, collection service with an injectable reader, UI). The strict red→green loop and agreeing seams with the user first were **not** followed: tests were written alongside each slice, not before it. |

Listed but not opened in the first pass, so not claimed there: design-taste-frontend (web-page
oriented), codebase-design, writing-plans, brainstorming, systematic-debugging and the animation
skills. `animate` was read in the 0.1.2 pass below; review-animations and improve-animations were not.

## 0.1.2 pass (sidebar, logo, splash, installer)

| Skill | Read | Applied | Effect |
|---|---|---|---|
| **frontend-design** | Full (re-read for this pass) | Yes | The design stayed inside the approved system: no new colours (the emboss is two theme tokens) and no new typeface (the monogram reuses the wordmark's Instrument Sans). The boldness goes into one place, the logo's finish. Navigation icons stay quiet in `text2` and the active page gets only a fill. Copy follows its writing rules: "Try again" / "Quit", and an error that says what happened and that the evidence is unchanged. |
| **animate** | Full | Yes | It gated the motion decisions. The splash fade passed: rare, once per launch, its purpose to keep the change from being jarring. It got opacity only, 240 ms, `cubic-bezier(0.23, 1, 0.32, 1)` (the skill's strong ease-out), and no fade under reduced motion. The sidebar collapse failed the gate (keyboard-triggered, and it would animate layout width), so it is instant. |


## 0.1.3 interface review

The review used the installed frontend-design writing guidance for plain action labels and evidence limitations, ui-ux-pro-max's focus-state guidance for visible keyboard focus, and emil-design-eng's feedback guidance for the outlined buttons. Both detail levels use the same Qt widgets, fonts and theme tokens. The before/after Settings captures are in `docs/screenshots/changes/`.


## 0.1.4 evidence workspace

Reviewed the available skill catalog for relevance to the existing Qt interface. The frontend-design guidance on hierarchy informed the source rows and shorter introductions. The ui-ux-pro-max guidance on reflow informed the wrapping source name and status line. The emil-design-eng interaction guidance informed the instant difference filter and on-demand access details.
