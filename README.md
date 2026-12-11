# Scrub

Scrub is a local tool for masking personal data and secrets before sharing logs, configs, and other text files with an LLM. It replaces sensitive values with placeholders like `[EMAIL_1]` and `[TOKEN_1]`. The same value gets the same placeholder across pasted text and files, so you can follow it through a debugging session.

## Usage

1. Build Scrub (see below), then open `dist/index.html` in your browser. It is a single self-contained HTML file, so it works offline.
2. Paste text or drop files or folders onto the page.
3. Review the sanitized output, then copy it for your LLM or download the files as a ZIP.

## Building

Requires Node 22 or later.

```bash
npm install
npm run build
```

This writes `dist/index.html`. Run `npm test` to run the tests.

## License

MIT. See [LICENSE](LICENSE).
