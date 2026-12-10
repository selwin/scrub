# Scrub: implementation plan

The spec is `HANDOFF.md` (the brief) plus mockups 1–4; where they disagree, the brief wins. Stages 1–5 are logic with barebones styling; stages 6–7 are visual fidelity and acceptance. Work stops after each stage for review.

## Stage 1: Engine core + brief baseline rules
**Goal**: `sanitize(text, opts, session)` masks the brief's rule table; the placeholder map lives for the session.
**Success Criteria**: mockup-2 log and mockup-4 `.env` produce the mockup output exactly; JSON/YAML keys stay readable; negatives (timestamps, UUIDs, order numbers, git SHAs) are untouched; 5 MB minified JSON finishes in bounded time.
**Tests**: `test/sanitizer.test.js` (fixtures, positives, negatives, session, counts, regex safety); `npm run bench` reports 1 MB timing.
**Status**: Complete

## Stage 1 rework: simpler engine
**Goal**: one line-value rule for line-start keys (quoted on its line, else to end of line plus the indented block below), two scanner passes instead of four, and no YAML anchor parsing (an alias under a sensitive key masks every anchored value).
**Success Criteria**: tests pass with the fail-closed expectation changes; `src/sanitizer.js` under ~450 lines; bench no slower.
**Tests**: updated `test/sanitizer.test.js` cases and `config.yaml.expected`; regex-safety workload unchanged.
**Status**: Not Started (deferred; Stage 3 was built on the current engine)

## Stage 2: Extended detectors
**Status**: Dropped. Detection is exactly the brief's table. Known gap: a provider token with no key in front of it (`sk-ant-…` in prose, `--token glpat-…`, webhook URLs) is not masked unless it is one of the brief's formats.

## Stage 3: Build + worker + text row (barebones)
**Goal**: `npm run build` produces `dist/scrub.html`; pasting works end to end from `file://`. The engine splits into pure `findSpans` and session-owning `applySpans`; a stateless Blob-URL worker runs only `findSpans`, with main-thread fallback.
**Success Criteria**: CSP present, no remote sources, size budget, one copy of the engine; mockup-2 paste gives 8 masked with `data-engine="worker"`; Copy and Download use the full output when the preview is truncated; a blocked copy says to use Download.
**Tests**: `test/build.test.js`; browser check.
**Status**: Complete

## Stage 4: Files row + zip (barebones)
**Goal**: drop/browse files and folders, skip binaries and >50 MB, Copy all, zip download. Each file is one `runSpans` call; a path is sanitized whole in one `sanitize()` call.
**Success Criteria**: zip round-trips through `unzip`; binaries listed as skipped; settings re-run keeps placeholders (`rescrubAll()` is in place; it is exercised from the Settings dialog in Stage 5).
**Tests**: `test/zip.test.js` (archives extract with `unzip` and `ditto`: folders, UTF-8 names, a file named like a folder); `test/files.test.js` (binary sniffing, zip paths, Copy-all fences); browser check.
**Note**: the zip writer is client-zip (MIT, pinned dev dependency), which `build.mjs` copies into the page with its license notice. This departs from the brief's "write the zip writer inline" at the user's request.
**Status**: Complete

## Stage 5: Preview modal, Settings, Custom patterns, Shortcuts (barebones)
**Goal**: preview dialog with ←/→, settings with live counts, custom patterns each run as their own `runSpans` request with a 2 s timeout and merged into the main request as detector matches.
**Success Criteria**: focus returns on close; a runaway custom pattern is disabled with a notice and the session is untouched.
**Tests**: `test/sanitizer.test.js` (custom patterns merge with built-ins; the two-step pipeline equals one step); browser checks.
**Notes**: pattern *n* masks as `CUSTOM_n` (`[CUSTOM_1_1]`), so each has its own count. The timeout runs from when the worker starts a pattern, not from when it is queued. Paths get the custom-pattern pass in the worker before a file's status is final. Custom patterns never run on the main thread.
**Status**: Complete

## Stage 6: Visual system
**Goal**: match the mockups (tokens, fonts, Octicons, components, 390px layout).
**Success Criteria**: side-by-side screenshots match; file stays under ~400 KB or falls back to system fonts.
**Tests**: screenshot comparison; `test/build.test.js` (fonts and icons embedded, every `url()` is `data:`, every icon reference resolves).
**Notes**: fonts are the `@fontsource` Latin woff2 files, base64-embedded (page is ~320 KB). Icons are one `<symbol>` sprite from `@primer/octicons`, drawn with `<use href="#i-…">`; the build rejects unknown icon ids. Small text the mockups set in `#8A8A8A`/`#9A9A9A` uses `#626262`, and hover text uses `#A85200` instead of `#C25E00`, for 4.5:1 contrast. Fonts carry their copyright lines and the OFL text; over budget, the page drops both. "Browse folder" sits next to "Browse files" as a text button. Successful copies are announced but not shown (the check icon is the visual cue); a blocked copy or failed zip is shown.
**Status**: Complete

## Stage 7: Acceptance
**Goal**: work through brief §6 against `dist/scrub.html`.
**Success Criteria**: every checklist item passes, including: Copy uses the full output when the preview is truncated.
**Tests**: manual and browser checks.
**Status**: Not Started
