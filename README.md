# ReconWeave

**Attack-surface mapping · Web crawling · Passive OSINT · Secret-pattern detection**

ReconWeave is a desktop reconnaissance helper for authorised security assessments and lab environments. It combines a Tkinter interface with a bounded HTTP crawler, URL and form extraction, JavaScript endpoint heuristics, passive OSINT lookups, regex-based secret detection, and scoped directory, DNS subdomain, and VHost discovery.

> **Use only within written authorisation and the agreed scope.**
>
> ReconWeave has an authorisation checkbox and confirmation prompts as guardrails, not as proof of permission. You are responsible for validating the exact hosts, ports, protocols, request rate, and activities approved by the asset owner.

## Features

### Crawler and application mapping

- Breadth-first crawling with configurable depth, page cap, timeout, delay, TLS verification, user-agent, and HTTP/HTTPS proxy. A depth value of `0` means unlimited depth; the page cap still applies.
- Extraction of links, scripts, forms, named inputs, query parameters, URL paths, API-like routes, and JavaScript `fetch`, Axios, XHR, and redirect patterns.
- Optional discovery from `robots.txt` and XML sitemaps.
- Tracks response status, response length, redirect history, and basic security-header observations.
- Keeps crawl requests within the configured scheme/port and host scope. Out-of-scope redirects are recorded but not followed.

Endpoint extraction is heuristic rather than a JavaScript parser. Minified code, dynamically generated routes, framework-specific APIs, and unusual syntax may be missed; regex matches can also be false positives.

### Page content storage and search

- Optional saving of decoded text responses during a crawl. Enable **Save fetched text content for searching** in Crawl Options before starting.
- Case-insensitive substring search across discovered URLs and saved response text. For example, searching for `front` finds URLs containing `front` and pages whose saved response text contains `front`.
- Search results show whether the match came from the URL, the response content, or both. Select a result to preview its saved text, or open/copy its URL.
- Saved content can be exported separately as JSON. The normal crawl-results JSON export also includes the `saved_content` category.
- Storage is bounded to **50,000 characters per URL** and **5 million characters per crawl**. Saving is opt-in and disabled by default.

The crawler stores decoded response text as received, including HTML source, JavaScript, JSON, XML, and plain text when the response is recognised as text. Binary assets such as images and PDFs are not saved as page text. Text beyond the storage limits is truncated or skipped. URL search works even when content saving is disabled; searching response bodies requires saving to have been enabled for that crawl.

### Passive OSINT

- Certificate Transparency data from `crt.sh`.
- Historical URLs from the Internet Archive CDX API.
- Optional DuckDuckGo results when a compatible `ddgs` or `duckduckgo-search` package is installed.
- Domain-boundary filtering before OSINT results are shown.
- OSINT reuses the single target in **Target Configuration**; results retain the target they were collected for, and equivalent URLs from different providers are de-duplicated.

Passive OSINT asks third-party providers for public data. It does not establish that a discovered host is in your contractual scope. Review hosts individually before launching active requests.

### Secret-pattern scanning

The scanner searches fetched textual responses for patterns resembling cloud identifiers, API tokens, JWTs, private-key headers, internal IPv4 addresses, email addresses, and generic hard-coded secrets.

Matches are **unverified leads**, not proof that a credential is valid or exploitable. False positives and false negatives are expected. Results can contain sensitive material, so protect exports and delete them when no longer needed. Saved page content may also contain sensitive information; protect it and export only what you need.

### Directory, subdomain, and VHost discovery

- Built-in common wordlists and user-supplied wordlists, organised into separate Directory, DNS Subdomain, and VHost modes in Brute Session.
- Sequential or parallel checks across the brute modes, with configurable request delay, concurrency, timeout, proxy, and interesting HTTP statuses.
- DNS subdomain checks use validated hostname candidates and are restricted to the configured target's estimated domain scope.
- VHost checks keep the network destination fixed to the configured target and send each validated candidate as the HTTP `Host` header. Candidates are generated beneath the target's derived domain and do not change the network destination.
- For HTTPS VHost checks, TLS SNI remains the configured target hostname. Virtual hosts that require a different SNI value may therefore not be identified by this mode. Response status and length are shown for review; automatic wildcard-response baseline suppression is not included.
- Brute results support case-insensitive string search, mode filtering, HTTP status/status-class filtering, and JSON or text export. Crawl results support string search, category filtering, and HTTP status-class filtering (for result types that include a status).
- Copy a generated `ffuf` command from the context menu; review the command and scope before running it.

Parallel mode can create significant request bursts even when a per-worker delay is set. Use conservative settings against shared or production systems. The bundled root-domain logic is a **best-effort heuristic**, not a complete Public Suffix List. Be especially careful with country-code suffixes and multi-tenant hosting domains. When uncertain, disable subdomain expansion and use an explicit host allowlist.

### Results, visualisation, and export

- Tabs: **Crawl**, **Results & Headers**, **Content Search**, **Brute Session**, **OSINT & Dorking**, **Secrets & Creds**, **Wordlists / Config**, and **Graph & Tree View**.
- Dark, Light, and Cyber interface themes.
- JSON exports for crawl, saved content, brute, and secret results; URL-list, Graphviz DOT, and Mermaid exports for visualisation.

Missing security headers and server banners are observations. They are not, by themselves, confirmation of an exploitable vulnerability.

## Requirements

- Python 3.8 or later.
- Tkinter. It is usually bundled with Python on Windows and macOS. On Debian/Ubuntu/Kali, install it with:

  ```bash
  sudo apt update
  sudo apt install python3-tk
  ```

Core crawling and parsing use Python's standard library. DuckDuckGo search is optional. Install one compatible package if you want that source enabled:

```bash
python -m pip install ddgs
```

A legacy-compatible alternative, when suitable for your Python version, is:

```bash
python -m pip install duckduckgo-search
```

## Installation and launch

```bash
git clone https://github.com/giriaryan694-a11y/ReconWeave.git
cd ReconWeave
python main.py
```

On Linux, if the GUI does not open, verify that the Tkinter package is installed and that a graphical display is available. ReconWeave is a desktop Tk application; a headless SSH shell alone is not sufficient to show the interface.

## Basic workflow

1. Start ReconWeave and enter the exact authorised target URL in **Target Configuration**.
2. Confirm that written authorisation covers the target, protocol, port, and planned activity. Editing the target URL clears the confirmation.
3. Start with a conservative crawl: a low page cap, a positive delay, TLS verification enabled, and subdomain inclusion disabled unless it is explicitly in scope.
4. Enable **Save fetched text content for searching** before the crawl when body-text searches are needed. URL search remains available without it.
5. Review **Results & Headers**, **Content Search**, **Secrets & Creds**, and **Graph & Tree View**. Treat findings as leads and verify them manually.
6. Before active directory or subdomain discovery, review the selected bases and wordlist. Keep parallelism low on shared systems and stop immediately if the owner requests it.
7. Export only the data you need. Secret and page-content exports may contain credentials or personal information.

### Using Burp Suite or OWASP ZAP

1. Start the local proxy listener (for example, Burp's `http://127.0.0.1:8080`).
2. Enter the listener URL in ReconWeave's **Proxy** field.
3. Start the intended crawl or brute session and verify the requests in the proxy history.
4. Keep TLS verification enabled where possible by trusting the proxy's CA certificate. Disabling verification makes the connection less secure and should be limited to controlled local testing when necessary.

## Regression tests

The accompanying `test_reconweave.py` exercises URL normalization, scheme/port scope checks, redirect restrictions, response-size bounds, form parsing, regex extraction, word validation, secret-finding de-duplication, and OSINT domain matching. Tests use a local HTTP server and do not scan external targets.

```bash
python -m unittest -v test_reconweave.py
python -m unittest -v test_vhost_features.py
python -m py_compile main.py
```

## Project files

```text
ReconWeave/
├── main.py              # Desktop application
├── README.md            # Project documentation
├── test_reconweave.py   # Existing local regression tests
├── test_vhost_features.py # Local VHost and HTTP Host-header tests
└── LICENSE              # Include the repository's actual license file
```

## Credits and licence

**Author:** Aryan Giri · `giriaryan694-a11y`

Apache 2.0
