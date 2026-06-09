# CodeSanitize

CodeSanitize is an offline, bilingual privacy sanitizer for safely sharing code
with AI tools.

GitHub: https://github.com/nullamix/CodeSanitize

GitHub Pages: https://nullamix.github.io/CodeSanitize/

## Features

- Detects API keys, tokens, JWTs and private keys
- Protects private IPs, MAC addresses, internal hostnames, emails and user paths
- Optional URL/domain protection and identifier renaming
- Reversible comment and string protection
- Editable custom value mappings stored locally in the browser
- Blacklist import/export using JSON
- Mapping export/import for restoring AI responses
- English UI by default with a Persian RTL option
- No backend and no network requests from the application

URL/domain protection and identifier renaming are disabled by default to preserve
code context. They can be enabled from the protection rules.

## Run locally

```bash
npm start
```

Open `http://localhost:4173`.

Run tests:

```bash
npm test
```

## GitHub Pages deployment

Pushes to the `master` branch are tested and deployed automatically by
`.github/workflows/deploy-pages.yml`.

In the GitHub repository, open **Settings → Pages** and set **Source** to
**GitHub Actions** once. The deployed site is available at:

https://nullamix.github.io/CodeSanitize/

## Run with Docker Compose

```bash
docker compose up --build -d
```

Open `http://localhost:4173`.

To use another host port:

```bash
CODE_SANITIZE_PORT=8080 docker compose up --build -d
```

Stop the service:

```bash
docker compose down
```

## Blacklist JSON

`blacklist.json` is the single source of truth for built-in custom mappings:

```json
{
  "format": "code-sanitize-blacklist",
  "version": 2,
  "mappings": [
    {
      "source": "Company Name",
      "replacement": "Company A"
    },
    {
      "source": "internal-project-name",
      "replacement": "sample-project"
    }
  ]
}
```

Mapping sources are exact, case-sensitive strings. The longest overlapping source
is mapped first. Custom replacements are applied after all automatic rules, so
they remain exactly as entered. Mappings are always active regardless of optional
rule settings. Replacement values must be unique and should not already occur in
the source code, otherwise exact restoration would be ambiguous.

Each JSON `source` is displayed as a read-only label in the UI. Its `replacement`
is shown in an editable textbox and changes take effect for the current browser
session without modifying `blacklist.json`.

**Add session mapping** creates a temporary source/replacement row. Temporary
rows affect sanitization in the current page but are not written to
`blacklist.json` and disappear on reload. **Reload blacklist.json** discards UI
changes and reloads the file.

## Security model

CodeSanitize is an assistance layer, not a security guarantee. Review generated
output before sharing it. Mapping files contain original sensitive values and
must be treated as confidential. The application CSP blocks external
connections; it permits only same-origin loading of `blacklist.json`.
