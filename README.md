# Silent Night

Silent Night is a read-only Python CLI for finding likely hardcoded credentials in local source/configuration files and inspecting public website source. It does not execute scanned code, authenticate, submit forms, or upload source contents. Website requests are simple, rate-limited `GET`s; discovered credentials are never sent in requests. Reports contain masked evidence only.

## Installation

Requires Python 3.10 or newer. From this directory:

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e .
python -m pip install pytest
pytest
```

## Local file scanning

```bash
silent-night scan ./project
silent-night scan ./project --format json --min-confidence 0.75
silent-night scan ./project --format csv --exclude vendor --exclude "generated/*"
```

The previous `silent-night ./project` invocation remains supported. Local scanning covers Python, JavaScript/TypeScript, C/C++, Java, Go, PHP, Ruby, Bash, PowerShell, JSON, YAML, TOML, XML, INI, and `.env` files. `.git`, `node_modules`, `.venv`, `venv`, and `build` are excluded by default. Files larger than 2 MiB, binary files, and non-UTF-8 files are skipped; use `--max-file-size BYTES` to change the size limit.

## Passive website scanning

Only scan websites and hosts you own or are explicitly authorized to assess. By default, website commands fetch the entered URL and same-origin linked resources. An additional host must be explicitly allow-listed, and every redirect is checked again before connecting.

```bash
silent-night web https://example.com
silent-night web https://example.com --format json
silent-night web https://example.com --output report.json
silent-night web https://example.com --allow-host static.example.com --format csv
```

The scanner fetches the HTML, linked JavaScript and stylesheets, CSS imports, externally referenced source maps, and source text embedded in those maps. It inspects inline HTML source without executing it. Cross-origin resources are not fetched unless their host is named with `--allow-host` or in the configuration. Allow-listed hosts are exact host names, not wildcard domains.

Private, loopback, link-local, multicast, reserved, and unspecified destinations are blocked by default. Use `--local-lab` only for an authorized local test environment; it does not expand the host scope. Redirect destinations receive the same scope and IP-address checks. Validated DNS addresses are pinned for each connection to prevent a second DNS lookup from changing the destination.

Requests have a 10-second timeout, a 0.2-second minimum interval, a 2 MiB per-response limit, and a 50-resource limit by default. Adjust these with `--timeout`, `--request-delay` (minimum 0.05 seconds), `--max-bytes`, and `--max-resources`. URLs that appear to contain credential material in their path or query are not fetched, and query values are redacted in displayed resource URLs.

## Source Inspector

`inspect` displays masked source from the page and retrieved JavaScript/CSS. HTML is shown as a raw response view with line numbers; minified JavaScript/CSS can be pretty-printed using a conservative formatter. Formatted output is labeled, and each displayed number still points to the original response line. A terminal supporting ANSI colors gets syntax highlighting.

```bash
silent-night inspect https://example.com
silent-night inspect https://example.com --scan
silent-night inspect https://example.com --search password
silent-night inspect https://example.com --save ./source
silent-night inspect https://example.com --scan --format json --output report.json
```

`--search` displays matching source lines. `--scan` adds findings with resource URL and original line coordinates, so they can be located in the displayed source. `--output` writes a masked report (a `.json` or `.csv` extension selects that format unless `--format` is explicit). `--save` saves fetched public resources unchanged under a host-named directory. Saved source is intentionally unmodified and may contain secrets; unlike reports and terminal views, it is not masked.

## Website-scanner modules

`url_validation` enforces host scope and public-address rules; `web_fetch` performs bounded, pinned HTTP `GET`s and rechecks redirects; `resource_discovery` parses linked assets, CSS imports, and public source maps without executing code. `web_scanner` reuses the local detector and entropy analysis, adding sensitive-comment findings and masked remediation records. `source_view` handles safe source display/search/formatting/saving, and `web_reporting` emits terminal, JSON, and CSV reports without source bodies.

## Detection configuration

The optional JSON config supports additional detection patterns and exact, explicitly authorized website hosts:

```json
{
  "allowed_hosts": ["static.example.com"],
  "patterns": [
    {
      "name": "internal-service-key",
      "secret_type": "internal API key",
      "regex": "ACME-(?P<secret>[A-Z0-9]{16})",
      "confidence": 0.9
    }
  ]
}
```

Patterns need a named `secret` capture group containing only the value to mask. Pass the same config to `scan` or `web`/`inspect` with `--config scanner-patterns.json`. Python's regular-expression engine does not impose a time limit on custom patterns, so only use trusted configuration files.

## Detection and reports

Built-in checks recognize common username/password/token/secret assignments, database URLs containing credentials, private-key headers, and suspicious high-entropy strings. Website scans also flag potentially sensitive comments. Placeholder, example, and common test values are filtered. Entropy and comment checks are heuristics and can produce false positives.

Website terminal, JSON, and CSV reports include resource URL, original line, finding type, confidence, masked evidence, and remediation. JSON additionally includes safe resource metadata and retrieval errors; it never includes fetched source bodies. The local scanner's report format is unchanged.

## Limitations

Pattern scanning can miss secrets split across lines, encoded, dynamically generated, or stored in unsupported file types. The source formatter is intentionally lightweight and is for readability, not semantic editing; inspect its raw-response view when exact formatting matters. HTTP content is decoded for display/scanning, while `--save` preserves downloaded response bytes. The scanner does not follow arbitrary page links or execute JavaScript, and it has no browser rendering, authentication, form submission, or exploit behavior. Website tests use only a local mock HTTP server.
