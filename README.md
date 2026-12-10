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

Brute Session has three separate modes and each mode has its own wordlist library in **Wordlists / Config**. To import a file, open **Wordlists / Config**, find the matching **Directory**, **DNS Subdomain**, or **VHost Wordlists** section, then select **Import file**. The file is registered under its filename (a suffix is added if the name already exists) and becomes available in that mode's wordlist selector in **Brute Session**. You can also enter a custom name and file path and use **Add**. Supported filters are `.txt`, `.list`, and `.lst`; blank lines and lines beginning with `#` are ignored. Imported file paths are stored in the local ReconWeave config; the list files are not copied into the project. Existing saved DNS/Subdomain wordlists are copied into the new VHost library on first launch after this update.
Large wordlists are streamed line-by-line with a bounded 4 KB line buffer. Lines longer than 512 characters are rejected as candidates, oversized lines are skipped, each load stops after 2 million lines, and a brute run retains at most 100,000 validated candidates. The **Test** buttons count and validate entries on a background worker, so loading a large file does not block the Tkinter interface or create one giant in-memory string/list. Compatibility loader methods are also capped at 100,000 entries.

- **Directory Brute:** Uses the Directory wordlist library. In **Brute Session → Directory Brute**, select its wordlist and set **Extensions** to values such as `php,html,txt` to generate `index.php`, `index.html`, and `index.txt`. **Append trailing /** adds a slash to each generated path. The maximum word count applies after variants are generated.
- **DNS Subdomain Brute:** Uses its own DNS wordlist library. Entries should be hostname labels such as `www` or `api`; ReconWeave appends the derived domain and checks candidate hostnames within the configured target's estimated domain scope. The base is derived from **Target Configuration**.
- **VHost Brute:** Uses its own VHost wordlist library and sends validated candidates as the HTTP `Host` header while keeping the network destination fixed to the configured target. It does not resolve each candidate as a separate destination.

#### VHost append-domain and filters

- **Append domain** is enabled by default to preserve the previous ReconWeave behavior. When enabled, a wordlist entry `front` and domain `target_thm_room.com` produce the preview pattern `$payload$.target_thm_room.com` and the candidate Host value `front.target_thm_room.com`. `$payload$` is a placeholder for each wordlist entry, not literal text to put in the file. The `target_thm_room.com` name here illustrates the pattern; actual hostnames must use valid DNS labels (for example, `target-thm-room.com`), so underscores are not accepted in ordinary hostname labels.
- Turn **Append domain** off when the VHost wordlist already contains fully qualified hostnames, such as `front.target-thm-room.com`. With append disabled, entries outside the selected domain suffix are discarded.
- For a DNS target, the domain is derived from the configured target; you may select the target hostname, its derived registrable domain, or a hostname beneath that registrable domain. For an IP target, enter the authorised DNS domain explicitly in the **Domain** field. In both cases, the domain is used to build Host header candidates only; the network destination remains the configured target URL/IP.
- **Exclude status** accepts comma-separated codes or ranges, for example `404,500-599`. **Exclude response length** accepts comma-separated sizes or ranges, for example `1200-1500`. **Adjust length by hostname size** subtracts the candidate hostname length before applying the configured length exclusion, similar to Gobuster's VHost option.
- For HTTPS targets configured by DNS name, TLS SNI remains the configured target hostname; changing the HTTP `Host` header does not change SNI. With an IP target, entering a VHost domain still changes only the HTTP Host header. Virtual hosts that require a separate SNI name may not be identified. Automatic wildcard-response baseline suppression is not included.

Sequential or parallel checks use the shared request delay, concurrency, timeout, proxy, and interesting-status settings. Brute results support case-insensitive string search, mode filtering, HTTP status/status-class filtering, and JSON or text export. Crawl results support string search, category filtering, and HTTP status-class filtering (for result types that include a status). Copy a generated `ffuf` command from the context menu; review the command and scope before running it.

Parallel mode can create significant request bursts even when a per-worker delay is set. Use conservative settings against shared or production systems. The bundled root-domain logic is a **best-effort heuristic**, not a complete Public Suffix List. Be especially careful with country-code suffixes and multi-tenant hosting domains. When uncertain, disable subdomain expansion and use an explicit host allowlist.

### Results, visualisation, and export

- A left-side workspace navigation for **Crawl & Target**, **Results & Headers**, **Content Search**, **Brute Session**, **OSINT & Dorking**, **Secrets & Creds**, **Wordlists / Config**, and **Graph & Tree View**.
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
python -m py_compile main.py
```

## Project files

```text
ReconWeave/
├── main.py              # Desktop application
├── README.md            # Project documentation
├── test_reconweave.py   # Existing local regression tests
└── LICENSE              # Include the repository's actual license file
```

## Credits and licence

**Author:** Aryan Giri · `giriaryan694-a11y`

Apache 2.0
