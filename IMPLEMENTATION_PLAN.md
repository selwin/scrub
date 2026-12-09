# Scrub: implementation plan

The spec is `HANDOFF.md` (the brief) plus mockups 1–4; where they disagree, the brief wins. Stages 1–5 are logic with barebones styling; stages 6–7 are visual fidelity and acceptance. Work stops after each stage for review.

## Stage 1: Engine core + brief baseline rules
**Goal**: `sanitize(text, opts, session)` masks the brief's rule table; the placeholder map lives for the session.
**Success Criteria**: mockup-2 log and mockup-4 `.env` produce the mockup output exactly; JSON/YAML keys stay readable; negatives (timestamps, UUIDs, order numbers, git SHAs) are untouched; 5 MB minified JSON finishes in bounded time.
**Tests**: `test/sanitizer.test.js` (fixtures, positives, negatives, session, counts, regex safety); `npm run bench` reports 1 MB timing.
**Status**: Complete

## Stage 2: Extended detectors
**Goal**: second detector table (GitLab, npm, OpenAI, Anthropic, …; IBAN, SSN, MAC) mapped onto existing types.
**Success Criteria**: one positive per detector; negatives for collision-prone ones.
**Tests**: extended rows in `test/sanitizer.test.js`.
**Status**: Not Started

## Stage 3: Build + worker + text row (barebones)
**Goal**: `npm run build` produces `dist/scrub.html`; pasting works end to end from `file://` in a Blob-URL worker with main-thread fallback.
**Success Criteria**: CSP present, no remote sources, size budget; mockup-2 paste gives 8 masked with `data-engine="worker"`; manual-copy fallback holds the full payload.
**Tests**: build test; browser check; manual-copy check.
**Status**: Not Started

## Stage 4: Files row + zip (barebones)
**Goal**: drop/browse files and folders, skip binaries and >50 MB, sanitized paths, Copy all, zip download.
**Success Criteria**: zip round-trips through `unzip`; binaries listed as skipped; settings re-run keeps placeholders.
**Tests**: CRC32 vector; zip round trip.
**Status**: Not Started

## Stage 5: Preview modal, Settings, Custom patterns, Shortcuts (barebones)
**Goal**: preview dialog with ←/→, settings with live counts, custom patterns with a per-pattern 2 s watchdog.
**Success Criteria**: focus returns on close; a runaway custom pattern is disabled and the map survives the worker respawn.
**Tests**: browser checks.
**Status**: Not Started

## Stage 6: Visual system
**Goal**: match the mockups (tokens, fonts, Octicons, components, 390px layout).
**Success Criteria**: side-by-side screenshots match; file stays under ~400 KB or falls back to system fonts.
**Tests**: screenshot comparison.
**Status**: Not Started

## Stage 7: Acceptance
**Goal**: work through brief §6 against `dist/scrub.html`.
**Success Criteria**: every checklist item passes.
**Tests**: manual and browser checks.
**Status**: Not Started
