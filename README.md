# Vers

**Web Technology Fingerprinting & Patch Management Auditing Tool**

Vers identifies web technologies and, where possible, their **exact versions**
on an authorized target. It orchestrates a cooperative set of external scanners
and produces normalized, evidence-backed JSON that a separate CVE checker can
consume safely.

Vers is a patch-management and inventory aid, not an exploitation framework.
It does not query NVD, OSV, or any external CVE API.

- **Script version:** 3.0.0
- **Output schema version:** 1.0
- **Runtime:** Bash 4+
- **Platforms:** Linux and macOS (Windows via WSL)

---

## Table of contents

- [What Vers does](#what-vers-does)
- [Main features](#main-features)
- [How the scanning pipeline works](#how-the-scanning-pipeline-works)
- [Supported detection tools](#supported-detection-tools)
- [Requirements and dependencies](#requirements-and-dependencies)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Usage examples](#usage-examples)
- [Generated output files](#generated-output-files)
- [Version classification](#version-classification)
- [Confidence, evidence, and merging](#confidence-evidence-and-merging)
- [Conflicting versions](#conflicting-versions)
- [CPE readiness](#cpe-readiness)
- [Testing](#testing)
- [Limitations](#limitations)
- [Authorized-use disclaimer](#authorized-use-disclaimer)
- [Further documentation](#further-documentation)

---

## What Vers does

Vers answers a practical question:

> Which web technologies and versions are actually present on this authorized
> host, and which of those results are reliable enough to hand to a CVE checker?

It does this by:

1. Discovering hosts and passive hints.
2. Probing live web endpoints.
3. Running targeted deep-dive scanners.
4. Normalizing every observation into one technology record.
5. Separating exact versions from major versions, ranges, and unknowns.
6. Recording conflicts instead of silently picking a winner.
7. Exporting a conservative CVE-ready subset.

Vers never invents a missing version. If a tool reports only `8`, the result
stays a major version. If sources disagree, the conflict is reported.

---

## Main features

- **Cooperative pipeline** across passive, probing, and deep stages.
- **Version-first reporting**: by default, technologies with an `Exact`,
  `Major`, or `Range` version are shown; name-only detections are available
  with `--show-unresolved`.
- **Deduplication** by normalized technology name, even when several tools
  detect the same product.
- **Explicit version types**: `Exact`, `Major`, `Range`, and `Unknown`.
- **Two confidence axes**: detection confidence and version confidence.
- **Evidence retention**: source tool, stage, raw value, evidence type,
  location, value, URL, and timestamp.
- **Conflict reporting**: no automatic resolution; all observed versions are
  retained and CPE readiness is blocked.
- **Conservative CPE readiness**: exact version, sufficient confidence, no
  conflict, known vendor/product, application CPE, safe version characters.
- **Separate vulnerability observations** from technology fingerprints.
- **CVE-ready export** in `cve-ready.json`.
- **Structured JSON and JSONL outputs** suitable for automation.
- **WAF-aware behavior**: intrusive CMS enumeration and nmap are gated unless
  explicitly authorized with flags.
- **Reusable artifacts** for large domains and follow-up analysis.
- **Automated test suite** with realistic fixtures and mocked external tools.

---

## How the scanning pipeline works

Vers runs three phases and a version-resolution loop.

### Phase A — Passive

- `amass intel` and certificate-transparency (crt.sh) lookups.
- Skipped for IP addresses, `localhost`, `*.local` and single-label names,
  which public DNS/CT sources cannot know and should not be sent.
- No direct probing of the target.
- Produces subdomain hints, CDN/WAF hints, and occasional software strings from
  certificate metadata.
- Passive findings are low-trust hints and never carry an invented version.

### Phase B — Probing

- `httpx` establishes live URLs and baseline headers.
- A headless browser opens the page as a visitor would (`browser-detect.js`) and compares its
  headers, cookies, scripts, script variables and elements with Wappalyzer's public list of
  about 7,800 technologies. This finds libraries inside bundles and pages behind a script
  or a timed redirect. A product is also known by the title of its start page, such as "Oracle
  PeopleSoft Sign-in" (`page-titles.tsv`), which needs no further request. It stays on the target's host, sends only GET and HEAD requests, and clicks nothing.
- `Wappy` performs technology/version detection.
- `WhatWeb` collects plugins and banners.
- `Retire.js` scans downloaded JavaScript libraries.
- Library versions in pages, scripts and styles, from `library-signatures.tsv` (RequireJS, YUI, core-js, MathJax, Bootstrap, Font Awesome, Plyr), including libraries that a build tool put together in one script (React, React Router, Lenis, Framer Motion, Lucide, Tailwind CSS, shadcn/ui).
- Libraries inside packed scripts (`bundle-detect.js`). Build tools remove version numbers and
  rename variables, but keep property names, texts and larger numbers. Vers compares those, per
  function, with every npm release of 99 libraries in `library-functions.tsv.gz`. The answer is
  one release or a short range, and no version when the script fits no release well.
- `testssl.sh` inspects the TLS terminator and service banners.

### Phase C — Deep dive

- `WhatWeb -a 3` aggressive pass.
- `nuclei` technology templates.
- CMS router: `WPScan`, `Droopescan`, `CMSmap`, `JoomScan`.
- Static asset fingerprints from `fingerprints.db`.
- Public files compared with known releases from `release-files.tsv`, for a detected product without a version: Moodle, WordPress, Joomla, Drupal, Redmine, Matomo, MediaWiki, Nextcloud and the other products of `tools/products.tsv`. A build made between two releases can have the same public files as the next release, so the confidence is never above medium.
- Public version pages of a detected product without a version, from `version-pages.tsv`, such
  as Gitea's `/api/v1/version`. A page is read when its product was detected, or when the
  title of the website names it.
- `nmap -sV` last, after WAF detection and confirmation.
- Custom error-provocation fallback in `deep` mode only.

### Version-resolution loop

After each stage, technologies that already have an **Exact** version are
skipped. Name-only, `Major`, `Range`, and inferred results keep escalating until
an exact version is confirmed or the pipeline is exhausted.

The final table is version-first. Use `--show-unresolved` to include
technologies without a resolved version. The source column shows at most two
tools.

### Modes

| Mode | What runs | Authorization |
| --- | --- | --- |
| `passive` | amass intel + CT-log hints only | No direct probing |
| `standard` | Passive + probing + targeted deep dive | Default |
| `deep` | Standard + custom error-provocation fallback | Requires `--i-have-permission` |

---

## Supported detection tools

Vers treats each tool as a plugin with a stable stage function. Optional tools
that are not installed are skipped with a warning.

| Tool | Phase | Role |
| --- | --- | --- |
| `amass` | Passive | Subdomain discovery and CT-log hints. |
| `curl` | Passive/probing/deep | Fetch pages, headers, CT JSON, and fallback responses. |
| `httpx` | Probing | Live URL baseline, status, server header, technology strings. |
| `wappy` | Probing | Wappalyzer-style technology and version detection. |
| `whatweb` | Probing/deep | Plugin aggregation, banners, `HTTPServer`, `X-Powered-By`. |
| `retire` | Probing | JavaScript library versions and Retire.js vulnerability data. |
| `testssl.sh` / `testssl` | Probing | TLS findings, service banners, implementation quirks. |
| `nuclei` | Deep | Template-driven technology and version extraction. |
| `wpscan` | Deep CMS | WordPress core, plugin, theme versions and vulnerability data. |
| `droopescan` | Deep CMS | Drupal and other CMS version candidates/ranges. |
| `cmsmap` | Deep CMS | CMS and plugin version text reports. |
| `joomscan` | Deep CMS | Joomla version and component detection. |
| `nmap` | Deep | Service/version probes and `http-server-header`. |
| `wafw00f` | WAF gate | Optional WAF fingerprinting before intrusive stages. |
| `nc` | Deep fallback | Error-provocation fallback in `deep` mode. |
| `fingerprints.db` | Deep | Local static-asset hash matches (optional database). |
| `library-signatures.tsv` | Probing | Text in pages, scripts and styles that carries a library's version. |
| `browser-detect.js` | Probing | Technologies in the page as a browser shows it. Optional: needs `node`, `playwright-core` (in `NODE_PATH`), a Chromium (`VERS_BROWSER`) and `fingerprints_data.json` from [wappalyzergo](https://github.com/projectdiscovery/wappalyzergo) (MIT). |
| `page-titles.tsv` | Probing | Titles by which about 300 start pages name their product. Made with `tools/build-page-titles.py` from the panel templates of [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) (MIT). |
| `own-fingerprints.json` | Probing | Technologies missing from Wappalyzer's list, in the same format. |
| `bundle-detect.js` | Probing | Libraries inside packed scripts, from `library-functions.tsv.gz`. Optional: needs `node`, `acorn` and `acorn-walk` (in `NODE_PATH`). |
| `version-pages.tsv` | Deep | Pages where a product shows its version to every visitor. |
| `product-names.tsv` | All | NVD's vendor and product for a technology, each checked against NVD. |
| `release-files.tsv` | Deep | Which release has which copy of a public file. Rebuild it with `tools/build-release-files.py`. |

### Keeping the reference files fresh

A release that is missing from a reference file looks like the ones beside it, so rebuild both
files regularly. Each command only downloads what is new since its last run.

```bash
mkdir -p ../work/files ../work/functions
tools/build-release-files.py ../work/files > /tmp/release-files.tsv && mv /tmp/release-files.tsv .
npm install --prefix ../work/tools acorn@8 acorn-walk@8 esbuild pacote semver
NODE_PATH=../work/tools/node_modules tools/build-library-functions.js ../work/functions
```

To add a product or a library, add a line to `tools/products.tsv` or `tools/libraries.tsv` first.

### Source trust ranks

Source ranks influence confidence and conflict resolution:

| Source | Rank |
| --- | --- |
| `wpscan`, `fingerprints` | 100 |
| `joomscan` | 95 |
| `droopescan` | 90 |
| `cmsmap` | 85 |
| `nmap`, `testssl` | 80 |
| `retire` | 70 |
| `wappy` | 65 |
| `whatweb` | 60 |
| `nuclei` | 55 |
| `httpx` | 50 |
| `vers` fallback | 35 |
| `amass` / CT hints | 20 |

A high rank means the source is trusted more, not that a banner is guaranteed
to be truthful.

A banner gives a product a version only when the version directly follows the
product's name: `Server: Apache (Ubuntu) PHP/8.1.2` is PHP 8.1.2 and Apache with
an unknown version. Distribution package revisions are removed, so
`7.4.33-1+deb11u5` is reported as `7.4.33`. The fix level of the package is
therefore not visible in the version.

---

## Requirements and dependencies

### Required

- **Bash 4 or newer** (associative arrays)
- **`jq`**
- **`curl`**
- **`httpx`** for `standard` and `deep` modes
  - `passive` mode requires only `jq` and `curl`

### Optional

- `amass`
- `wappy`
- `whatweb`
- `retire`
- `testssl.sh` or `testssl`
- `nuclei`
- `nmap`
- `wpscan`
- `droopescan`
- `cmsmap`
- `joomscan`
- `wafw00f`
- `nc`
- `timeout` (GNU coreutils; recommended)
- `openssl`

### Optional environment variables

| Variable | Purpose |
| --- | --- |
| `WPSCAN_API_TOKEN` | Optional. WPScan fingerprints core, theme and plugin versions without it; a token only adds WPScan's own vulnerability data. Vers never enumerates WordPress users. |
| `FINGERPRINTS_DB` | Override the path to `fingerprints.db`. |
| `LIBRARY_SIGNATURES_DB` | Override the path to `library-signatures.tsv`. |
| `BROWSER_FINGERPRINTS` | Override the path to `fingerprints_data.json`. |
| `VERS_BROWSER` | The Chromium program that `browser-detect.js` starts. |
| `VERSION_PAGES_DB`, `PRODUCT_NAMES_DB` | Override the paths to `version-pages.tsv` and `product-names.tsv`. |
| `RELEASE_FILES_DB`, `LIBRARY_FUNCTIONS_DB` | Override the paths to `release-files.tsv` and `library-functions.tsv.gz`. |
| `NO_COLOR` | Disable ANSI colors. |

---

## Installation

Clone or download the project, then make the script executable:

```bash
git clone <repository-url> vers
cd vers
chmod +x vers
./vers --help
```

Optionally install it on your `PATH`:

```bash
sudo install -m 755 vers /usr/local/bin/vers
```

### Install core dependencies

Debian/Ubuntu:

```bash
sudo apt-get update
sudo apt-get install -y jq curl
```

macOS:

```bash
brew install jq curl
```

Install `httpx` with Go:

```bash
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
```

Ensure `$(go env GOPATH)/bin` is on your `PATH`.

### Install optional tools

Use the package manager or upstream project for your platform. Typical options:

```bash
# Go-based tools
go install github.com/owasp-amass/amass/v4/cmd/amass@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/gokulapap/wappalyzer-cli/cmd/wappy@latest

# JavaScript
npm install -g retire

# Ruby
gem install wpscan
wpscan --update   # once: Vers runs WPScan with --no-update and it will not
                  # scan until its local database has been downloaded
# whatweb is often available as a distro package:
sudo apt-get install -y whatweb

# Python
pip install droope-scan wafw00f

# System packages
sudo apt-get install -y nmap netcat-openbsd testssl.sh joomscan
```

CMSmap and JoomScan may also be installed from their upstream repositories.
Missing optional tools are skipped with a warning.

---

## Quick start

Run a standard scan against a host you are authorized to test:

```bash
./vers -u https://app.example.com -o report.json
```

This writes the full report to `report.json` and hand-off artifacts to
`report.artifacts/`.

For a completely passive first look:

```bash
./vers -u example.com -m passive -o passive.json
```

---

## Usage examples

All examples below use supported CLI arguments.

### Standard scan with JSON and a custom artifacts directory

```bash
./vers -u https://app.example.com \
  -o report.json \
  --artifacts-dir ./app-artifacts
```

### Passive OSINT-only profile

```bash
./vers --url example.com --mode passive -o passive.json
```

### Deep audit with throttling and no nmap

```bash
./vers -u https://app.example.com -m deep --i-have-permission \
  --delay 2 --no-nmap -o audit.json -v
```

### Force nmap after a WAF warning

```bash
./vers -u https://app.example.com --force-nmap -t 45
```

### Include amass-discovered in-scope hosts

```bash
./vers -u https://blog.example.com --include-discovered
```

### CMS-only deep dive

```bash
./vers -u https://cms.example.com --cms-only --force-intrusive
```

### Skip CMS scanners

```bash
./vers -u https://app.example.com --skip-cms -o report.json
```

### Show name-only detections in the report

```bash
./vers -u https://app.example.com --show-unresolved -o report.json
```

### Tune Wappy confidence and Retire.js script limits

```bash
./vers -u https://app.example.com \
  --wappy-min-confidence 70 \
  --retire-max-scripts 100
```

### Verbose debugging

```bash
./vers -u https://app.example.com -v
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Completed. Findings may still be unresolved. |
| `1` | Usage error, failed validation, missing core dependency, or export failure. |
| `2` | Interrupted. |

---

## Redirects and scan scope

You authorize a scan of one host, so Vers follows redirects only while they stay
on that host (any port or scheme). If the target redirects elsewhere, for
example `example.com` to `www.example.com` or to a login provider, Vers warns,
does not follow, and reports only what the target itself shows. Scan the other
host separately if you are authorized to. Wappy cannot be limited this way, so it
is skipped for such targets.

JavaScript files that the page loads from another host, such as a CDN, are still
downloaded, as any browser would, so Retire.js can identify the library.

---

## Generated output files

With `-o report.json`, Vers writes the full report. With `--artifacts-dir`, it
writes hand-off files to that directory. Default artifacts location is
`<output-base>.artifacts/` or `./vers-artifacts/<host>/`.

| File | Contents |
| --- | --- |
| `report.json` | Full machine-readable report: technologies, CVE-ready subset, vulnerability observations, and summary counts. |
| `cve-ready.json` | Only technologies that passed conservative CPE checks. |
| `findings.tsv` | Event TSV: category, technology, version, source, stage, version type, version confidence, detection confidence, CPE-ready flag. |
| `findings.jsonl` | One immutable normalized detection event per line. |
| `vulnerabilities.jsonl` | Vulnerability observations, separate from technology fingerprints. |
| `amass-raw.txt` | Raw amass/CT output. |
| `subdomains.txt` | Deduplicated, in-scope subdomains. |
| `discovered-urls.txt` | URLs discovered during the run. |
| `live-urls.txt` | URLs that responded to `httpx`. |
| `wappy.jsonl` | Wappy detections, one JSON object per URL. |
| `nuclei.jsonl` | Nuclei findings in JSONL. |
| `retire-scripts.txt` | JavaScript URLs sent to Retire.js. |
| `retire-map.tsv` | Local JS file to original URL mapping. |
| `retire-results.tsv` | Retire.js component/version/vulnerability rows. |

`findings.tsv` and `findings.jsonl` are event logs, so one technology can appear
multiple times. The `technologies` array in the full report is deduplicated by
normalized technology name.

### Abridged example report shape

```json
{
  "schema_version": "1.0",
  "tool": "vers",
  "version": "3.0.0",
  "target": "https://example.com",
  "technologies": [
    {
      "category": "Web Server",
      "technology": "Nginx",
      "vendor": "nginx",
      "product": "nginx",
      "version": "1.18.0",
      "version_type": "Exact",
      "version_confidence": "high",
      "detection_confidence": "high",
      "observed_versions": ["1.18.0"],
      "sources": ["testssl", "whatweb"],
      "evidence": [
        {
          "type": "header",
          "location": "Server",
          "value": "nginx/1.18.0",
          "url": "https://example.com"
        }
      ],
      "conflict": false,
      "cpe": {
        "type": "a",
        "vendor": "nginx",
        "product": "nginx",
        "cpe23": "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*",
        "ready": true,
        "reason": "exact_version_with_cpe_mapping"
      }
    }
  ],
  "summary": {
    "technologies": 1,
    "exact_versions": 1,
    "cve_ready": 1
  }
}
```

The full report also contains a `cve_ready` array and a `vulnerabilities` array.
They are omitted above for brevity.

### Example vulnerability observation

```json
{
  "schema_version": "1.0",
  "technology": "DOMPurify",
  "version": "3.3.3",
  "version_type": "Exact",
  "source": "retire",
  "vulnerability_count": 2,
  "vulnerability_ids": ["CVE-2024-45801", "CVE-2024-47875"],
  "detail": "severity=high,medium",
  "evidence_url": "https://example.com/app.js",
  "observed_at": "2026-01-01T00:00:00Z"
}
```

Vulnerability records are source-reported leads, not independently validated
CVEs.

---

## Version classification

Every finding has a `version_type`:

| Type | Meaning | Examples |
| --- | --- | --- |
| `Exact` | A concrete release, optionally with a prerelease/patch suffix. | `1.18.0`, `6.4.2`, `1.1.1k`, `3.0.0-rc1` |
| `Major` | Only a single numeric component is known. | `8`, `6` |
| `Range` | A numeric span, not a single release. | `6.0-6.4`, `9.5.0-9.5.11` |
| `Unknown` | No usable version. The technology may still be inventoried. | `Unknown` |

Rules:

- A dotted left bound with a single numeric right bound (for example `1.2.3-1`)
  is treated as a revision suffix, not a range.
- An upper range bound such as `6.4` covers its patch releases, so `6.4.2` is
  considered inside `6.0-6.4`.
- Vers never expands `8` into a guessed `8.x.y`.
- A version must contain at least one digit. Header values such as `DENY`,
  `sameorigin`, or `max-age=2592000` never become versions.

---

## Confidence, evidence, and merging

### Detection confidence

How strongly the **technology itself** was detected, independent of version:

- source rank ≥ 80 → `high`
- source rank ≥ 50 → `medium`
- otherwise → `low`
- inferred-only observations are capped at `medium`

### Version confidence

How strongly the **specific version value** is supported:

| Version type | Base version confidence |
| --- | --- |
| `Exact` | source confidence level |
| `Major` | at most `medium` |
| `Range` | `low` |
| `Unknown` | `none` |

An exact version from a low-trust source is lowered to `low`. A tool may supply
an explicit override, such as WPScan's low-confidence core version, and that
override is honored.

### Evidence

Each event retains:

- `raw_technology`
- `raw_version`
- `source`
- `stage`
- `evidence.type`
- `evidence.location`
- `evidence.value`
- `evidence.url`
- `observed_at`

The aggregated technology record keeps up to 20 evidence items.

### Deduplication and merging

- Names are normalized (`nginx`, `Nginx`, and `nginx/1.18.0` become `Nginx`;
  `jquery.min.js` becomes `jQuery`).
- One technology has one aggregated record.
- Sources are merged; the same source is never repeated.
- Observed non-unknown versions are retained in `observed_versions`.
- A stronger candidate becomes the primary version using this order:
  1. higher version type (`Exact` > `Major` > `Range` > `Unknown`)
  2. higher version confidence
  3. more specific refinement (`1.18.0` over `1.18`)
  4. higher source rank
- A weaker candidate never silently replaces a stronger one.

### Noise rejection

Vers rejects header names and security-header values, bare numbers, IP
addresses, the scanned host, vulnerability identifiers (`CVE-*`, `GHSA-*`,
`CNVD-*`, `EDB-*`), and placeholders such as `null`, `none`, or `n/a`.

---

## Conflicting versions

Two versions conflict when they cannot describe the same release, for example:

- `2.4.49` vs `2.4.50`
- `6.4.2` vs `7.0.0`
- a major or range value that does not contain the exact value

Conflicts are never auto-resolved:

- `conflict` becomes `true`
- `conflict_detail` records which source reported which value
- `conflict_versions` lists every observed version
- the stronger candidate remains the primary version
- CPE readiness is blocked with reason `conflicting_versions`

This makes disagreement visible instead of hiding it.

---

## CPE readiness

A technology is CVE-ready only when **all** of these are true:

1. `version_type == "Exact"`
2. `version_confidence` is `high` or `medium`
3. no unresolved conflict
4. a vendor and product are known from the built-in identity map
5. the CPE type is application (`a`)
6. the version contains only CPE-safe characters (`A-Z a-z 0-9 . _ -`)

When ready, Vers emits a CPE 2.3 candidate:

```json
{
  "cpe": {
    "type": "a",
    "vendor": "nginx",
    "product": "nginx",
    "cpe23": "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*",
    "ready": true,
    "reason": "exact_version_with_cpe_mapping"
  }
}
```

### Non-ready reasons

| Reason | Meaning |
| --- | --- |
| `no_version` | No usable version was observed. |
| `major_only` | Only a major version is known. |
| `range_not_exact` | Only a range is known. |
| `low_version_confidence` | Exact value exists but confidence is `low`. |
| `conflicting_versions` | Sources disagree. |
| `no_cpe_mapping` | Vendor/product identity is not in the map. |
| `not_application_cpe` | The mapping is an OS or hardware CPE. |
| `unsafe_version_for_cpe` | Version contains characters unsafe for CPE 2.3. |
| `exact_version_with_cpe_mapping` | Ready. |

The identity map is finite. Unknown or ambiguous technologies are exported but
never marked CVE-ready. This prevents a CVE checker from matching vulnerabilities
against the wrong product.

---

## Testing

The test suite uses realistic fixtures and a mock tool dispatcher. It does not
perform network scans.

```bash
bash -n vers
bash tests/run-tests.sh
```

Keep temporary test files for inspection:

```bash
KEEP_TMP=1 bash tests/run-tests.sh
```

The suite currently covers:

- exact, major, range, and unknown versions
- duplicate detections and source merging
- conflicting versions and conflict-version synchronization
- malformed and empty tool outputs
- JSON and JSONL schema validity
- CVE-readiness rules and non-ready reasons
- vulnerability separation
- nmap flags, `TARGET_PORT`, and `-Pn`
- passive-mode dependency rules
- `TMPDIR` isolation and checked `mktemp` usage
- export failure propagation and exit codes

Run the full mocked CLI end-to-end. The fake-tool dispatcher selects a tool by
symlink name, so create a temporary tool directory first:

```bash
BIN="$(mktemp -d)"
for t in amass httpx wappy whatweb retire testssl.sh testssl nuclei nmap \
         wpscan droopescan cmsmap joomscan joomscan.pl curl wafw00f nc; do
  ln -sf "$PWD/tests/fakebin/fake-tool" "$BIN/$t"
done

PATH="$BIN:/usr/bin:/bin" \
VERS_FIXTURES="$PWD/tests/fixtures" \
./vers -u https://example.com -m standard --i-have-permission \
  --delay 0 --artifacts-dir /tmp/vers-artifacts -o /tmp/vers-report.json

rm -rf "$BIN"
```

`VERS_FIXTURES` is used only by the mock harness. A real run does not set it.

---

## Limitations

- **No external CVE lookup.** Vers does not query NVD, OSV, or any CVE API.
- **Finite CPE identity map.** Technologies without a mapping are inventoried
  but not CVE-ready.
- **CPE wildcards.** Update, edition, target software, and target hardware
  fields are not modeled beyond wildcards.
- **Range and major versions** cannot be matched one-to-one by CPE and are
  intentionally excluded from CVE readiness.
- **Source confidence is not ground truth.** A spoofed or rewritten banner can
  still produce a high-confidence observation.
- **Vulnerability data is source-reported.** Retire.js, WPScan, CMS scanner, and
  nuclei observations are preserved but not independently verified.
- **CDNs and WAFs can mask the origin.** Nmap and banner-based tools may see the
  edge rather than the application server.
- **Nmap scans a limited port set**: the target port plus common web ports.
- **Optional tools may be missing.** Their stages are skipped with a warning.
- **Event logs contain duplicates by design.** Use the aggregated
  `technologies` array for deduplicated inventory.
- **Conflicts are never auto-resolved.** This is intentional and conservative.

Per-source false positives and limitations are documented in
[`docs/cve-readiness.md`](docs/cve-readiness.md).

---

## Authorized-use disclaimer

Use Vers only on systems you own or have **written permission** to test.

Unauthorized scanning, fingerprinting, or error provocation against third-party
systems may violate law and acceptable-use policy. Vers is a patch-management
and inventory aid, not an attack framework. The operators of this tool are
solely responsible for authorization, rate limits, and rules of engagement.

If you are unsure whether you are authorized, stop and obtain permission first.

---

## Further documentation

- [`docs/cve-readiness.md`](docs/cve-readiness.md) — CVE readiness rules,
  confidence model, per-source limitations, and consumption guidance.
- [`docs/sample-output.json`](docs/sample-output.json) — generated sample report
  from a mocked end-to-end execution.
- `tests/run-tests.sh` — automated regression suite.
- `tests/fixtures/` — realistic tool-output fixtures.
