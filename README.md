# checkout-script-check

> `FAIL [6.4.3] unauthorized_dynamic_script: http://127.0.0.1:41635/thirdparty/unapproved-pixel.js`

Which scripts ran on your payment page, and which of them did nobody approve? This reads a HAR capture offline and answers with lines like the one above, mapped to PCI DSS v4.0.1 Requirements 6.4.3 and 11.6.1. Try it on a bundled test capture (needs Python 3.9 or later, nothing to install):

```bash
git clone --depth 1 https://github.com/clearlinetools/checkout-script-check
cd checkout-script-check
python3 checkout_script_check.py benchmarks/corpus-61/cases/gate1/F01/current.har --allowlist benchmarks/corpus-61/cases/gate1/F01/allowlist.json
```

```text
Page http://127.0.0.1:41635/checkout: 1 finding, 3 scripts (1 added at runtime, 0 inline, 0 inside cross-origin frames)
  FAIL [6.4.3] unauthorized_dynamic_script: http://127.0.0.1:41635/thirdparty/unapproved-pixel.js
       This script was requested at runtime, has no matching tag in the served HTML, and is not on the allowlist.
  NOTE baseline_not_supplied: No baseline supplied. The 11.6.1 comparison was not run.
```

The exit code is 1. The capture is a test page on `127.0.0.1` that we wrote ourselves, not a real shop.

**No install:** [drop a `.har` on the free browser version](https://clearlinetools.github.io/checkout-script-pack-lab.html). It runs locally and sends nothing.

## What it does

An offline command-line check for payment-page scripts and security headers. It reads a HAR capture, compares it with your allowlist and an approved baseline, and reports findings mapped to PCI DSS v4.0.1 Requirements 6.4.3 and 11.6.1.

One Python file, standard library only, no network access. MIT license.

It produces evidence for a reviewer. It does not decide whether you comply with PCI DSS, and it does not replace continuous monitoring of real customer sessions.

## Quick start

You need Python 3.9 or later.

```bash
python3 checkout_script_check.py current.har \
  --baseline approved.har \
  --allowlist allowlist.txt \
  --csv script-inventory.csv \
  --html-report evidence.html
```

| Exit code | Meaning |
|---:|---|
| 0 | No findings in the checks that ran |
| 1 | At least one finding |
| 2 | Input cannot be read, or a usage error |

By default, a check that could not run (for example, a script body missing from the HAR) is printed as `NOT CHECKED` and does not change the exit code. Add `--strict` to exit 1 in that case. We recommend `--strict` in CI.

## Record a HAR

In Chrome DevTools, open the Network panel, turn on **Disable cache**, reload the payment page in a fresh tab, and export the HAR. Use the sanitized export and a test card. HAR files can contain cookies, tokens and form data, so handle them as secrets.

With Playwright:

```js
const context = await browser.newContext({ recordHar: { path: "current.har", content: "embed" } });
const page = await context.newPage();
await page.goto("https://shop.example/checkout");
await context.close(); // writes the file
```

You can also pass a saved HTML file. HTML has no response headers, runtime scripts or script bodies, so those checks are listed as not run.

## Allowlist

One entry per line. Lines starting with `#` are comments.

```text
# Payment SDK
https://js.psp.example/v3/sdk.js
# Everything under one path
https://static.shop.example/checkout/*
# Relative to the payment page
/assets/checkout.js
# An approved inline script
sha384-<64 characters from the inventory CSV>
```

To record why a script is approved, add white space, `#` and the reason after the entry:

```text
https://js.psp.example/v3/sdk.js # Card SDK of our PSP, change CHG-1042
https://static.shop.example/checkout/* # First-party checkout bundles
sha384-<64 characters> # Inline boot script, reviewed 2026-12
```

The reason appears in the justification column of the CSV and in the evidence reports. If several entries match a script, the note on the exact URL is used, and otherwise the note on the first matching `/*` entry. A script inside an approved frame takes the note of the frame unless it has its own entry. A `#` with no white space before it is still part of the URL, and a line that starts with `#` is still a comment that applies to nothing.

URLs match exactly, including the query string. `*` is accepted only at the end, after the host and a slash. Inline scripts are checked against the allowlist only when it has at least one `sha384-` entry. A JSON array, or `{"allowed_scripts": [...]}`, also works. In JSON, an entry can be a string or `{"url": "...", "justification": "..."}`.

## What it reports

**6.4.3: scripts on the payment page**

- Scripts that are not on the allowlist, including those added at runtime
- Script tags without a usable `integrity` attribute, or whose captured body does not match it
- A missing CSP, or one that allows `'unsafe-inline'`, `'unsafe-eval'` or any host

**11.6.1: changes from the baseline** (needs `--baseline`)

- `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy` or `Permissions-Policy` removed or changed; CSP nonces are ignored
- External and inline scripts whose SHA-384 changed
- Scripts added or removed

A missing CSP or SRI attribute is not by itself a PCI DSS violation. The standard asks for a method to authorize scripts and assure their integrity, and these are two common ones. If a provider updates its script in place and does not support SRI, record the method you use instead.

## Outputs

| Option | Output |
|---|---|
| `--csv FILE` | Script inventory: `url,kind,authorized,sri_attribute,observed_sha384,business_justification_placeholder` |
| `--csv-inventory FILE` | Audit inventory: the `--csv` rows with `initiator_type,initiator_url,initiator_chain,injection_path,justification` (see "Who loaded each script") |
| `--sarif FILE` | SARIF 2.1.0 log |
| `--html-report FILE` | Evidence report as one HTML file |
| `--markdown-report FILE` | Evidence report as GitHub-flavored Markdown |
| `--json` | Full report on standard output |

Use `-` as the file name to write one of these to standard output. The justification column holds the note from the allowlist. Where there is none it holds a placeholder, and a person has to write the business or technical reason for that script.

### Who loaded each script

Chrome DevTools writes a non-standard `_initiator` object into each entry of the HAR it exports. When the capture has it, every script and frame row also says what loaded it:

| Field | Value |
|---|---|
| `initiator_type` | `parser`, `script`, or another type as written in the HAR (`other`, `preload`, `preflight`, ...) |
| `initiator_url` | The document, for a tag. For a runtime request, the script of the first call frame that has a URL (async parents included), or else `_initiator.url` |
| `initiator_chain` | The loader, then the loader of that loader, up to a document. Nearest first. At most 16 steps |
| `injection_path` | `parser`; `first_party_script` when every URL in the chain has the payment page's origin; `third_party_script` when at least one does not; `script_unknown_source`; `other` |

```text
  FAIL [6.4.3] unauthorized_dynamic_script: https://px.example/pixel.js
       This script was requested at runtime, has no matching tag in the served HTML, and is not on the allowlist.
       loaded by: https://cdn.example/tag-loader.js <- https://tags.example/tm.js <- https://shop.example/checkout (third_party_script)
```

- The fields are in the JSON inventory rows, in the findings `unauthorized_script`, `unauthorized_dynamic_script`, `unauthorized_frame` and `new_script_11_6_1`, in SARIF `properties`, in both evidence reports and in `--csv-inventory`.
- A script that reached the page through a script from another origin gets the note `third_party_injected_script` with its chain. It is a note, not a finding: an approved tag manager that loads an approved tag is normal.
- No finding is added or removed by `_initiator`. The codes, targets, details, SARIF fingerprints and exit status are the same with and without it.
- A HAR without `_initiator` gives the same JSON, `--csv`, SARIF and text output as version 0.2.0. Playwright `recordHar` (checked with 1.63.0) does not write the field. `--csv-inventory` then says `not_recorded`, and the reports say that the data is missing. Inline scripts are `not_applicable`.
- With Playwright you can add the field yourself: collect `initiator` from the DevTools Protocol event `Network.requestWillBeSent` and store it as `_initiator` on the matching entry.

### Evidence reports

`--html-report` writes one file for a reviewer or assessor. It has no scripts, no links, no images and one inline style sheet, and its own Content-Security-Policy allows nothing else, so opening it makes no network request. Print it or save it as PDF from the browser (A4 landscape).

It contains:

1. Result, with the number of findings and of checks that did not run
2. How the report was produced: time, tool version, the SHA-256 of each input file, and the capture time and recorder named in the HAR
3. Scope and limits
4. The 6.4.3 script inventory: URL, kind, allowlist status, SRI attribute, observed SHA-384, justification, what loaded it, findings
5. Cross-origin frames, each with the scripts requested inside it
6. The 11.6.1 comparison: every security header with its baseline and current value, and the script and frame differences
7. All findings, checks that did not run, and notes
8. A review record to sign

`--markdown-report` writes the same result for a job summary or a pull request comment. Each table shows at most 200 rows and says so when it cuts; the HTML report and the CSV always list everything.

Text from the capture and the allowlist is untrusted. In HTML it is escaped. In Markdown it is placed in code spans, so GitHub does not turn it into links, images, mentions or issue references. Control characters, and `|` in Markdown, are written as `\uXXXX`.

Set `SOURCE_DATE_EPOCH` to fix the report time for reproducible output.

If one HAR covers several pages, select the payment page with `--page-url`.

## GitHub Actions

The action runs the same file. Pin it to a full commit SHA.

```yaml
steps:
  - uses: actions/checkout@v4
  # Record current.har here, for example with Playwright against a staging checkout.
  - uses: clearlinetools/checkout-script-check@<full-commit-sha>
    with:
      current: current.har
      baseline: security/approved.har
      allowlist: security/allowlist.txt
      csv: script-inventory.csv
      sarif: checkout-scripts.sarif
      html-report: checkout-evidence.html
      markdown-report: checkout-evidence.md
      strict: "true"
  - if: always()
    run: cat checkout-evidence.md >> "$GITHUB_STEP_SUMMARY"
```

Do not upload HAR files as public build artifacts. The CSV, SARIF, reports and log contain full script URLs, including query strings. The reports also contain the security header values and the paths of the input files.

## Limits

- One capture shows one session. Scripts that load only for some visitors, regions or steps appear only if the capture includes them.
- Code created with `eval`, or inline scripts inserted into the DOM at runtime, does not appear in a HAR.
- Scripts from every document in the HAR are listed, including iframes. Inline scripts and tags are read from the main document only.
- A cross-origin frame is checked by its URL and origin. A change to the content of an approved frame, or to the scripts requested inside it, changes the hashes in the inventory but is not reported as a finding.
- An `<iframe srcdoc>` causes no request, so it does not appear in a HAR, and scripts inside it are not listed.
- A capture recorded with a warm cache has `304 Not Modified` responses without bodies. Those scripts are listed as `NOT CHECKED`. Record with the cache disabled.
- Inline scripts that contain per-request data always differ from the baseline. Move the data to a JSON block, which is not treated as a script.
- Script URLs that change on each request or release appear as one added and one removed script.
- Hashes come from the body stored in the HAR. A recorder that truncates or re-encodes bodies changes the hash.
- What loaded a script comes from `_initiator`, which the recording browser wrote. It names the file whose code made the request, so a shared loader function is named instead of the code that called it. On the payment page, one URL has one loader per capture: the first loaded request that carries the field. A script requested inside a frame keeps the loader of its own request. It is evidence for a reviewer, not proof of responsibility.

## Tests

```bash
python3 -B -m unittest test_checkout_script_check.py
```

### Re-run the browser-capture scenarios

[benchmarks/corpus-61](benchmarks/corpus-61) holds 61 synthetic checkout scenarios recorded with
headless Chromium (104 HAR files, 1.6 MB), each with its command line and expected result:
40 with a planted change, 19 clean controls and 2 documented limits. One standard-library script
runs this checker on all of them and compares exit status, findings and `initiator_chain` with
the record. It needs no network access and takes about 10 seconds:

```bash
python3 benchmarks/corpus-61/reproduce.py
```

On v0.3.0 the 40 scenarios with a planted change end with exit status 1 and the expected 82
findings, the 19 controls end with 0 and no finding, and the 2 limits are not detected (they are
the frame cases listed under Limits). All scenarios are test pages on `127.0.0.1` and
`*.localhost` that we wrote ourselves, not real shops, and 7 of the 61 are second recordings of
the same design. The result shows that the checker gives the recorded output on these captures;
it is not a detection rate and not a PCI DSS assessment. See the
[corpus README](benchmarks/corpus-61/README.md) for what it does and does not show.

## Related

- [Browser version](https://clearlinetools.github.io/checkout-script-pack-lab.html), which runs locally with no install
- [corpus-61](benchmarks/corpus-61): 61 synthetic scenarios with expected results, re-run with one command
- [Benchmark](https://github.com/clearlinetools/clearlinetools.github.io/tree/main/benchmarks/checkout-script-check): 30 controlled HAR captures and the comparison script

## Free and paid

Everything in this repository is free under the MIT license. We are also asking whether teams would want a paid option. Nothing paid exists yet.

| | Free: this repository (MIT) | Paid: proposals only |
|---|---|---|
| What exists today | The CLI, the GitHub Action, the pre-commit hook and the browser version, with every check and report described in this README | Nothing is built or sold. Two proposals: a one-time audit pass ($79) for a single evidence pack covering your payment pages, and annual CI ($149/year) for repeated checks against an approved baseline |
| Price and payment | $0. No account, no license key | Proposed prices. No order, no pre-order and no payment is taken |
| What you can ask us | False alerts, missed cases and captures the tool cannot read | Paying by invoice, rules for a team (for example how the allowlist and the baseline are approved), or an audit summary for a reviewer or assessor. These are questions we would like to hear, not features on offer |
| Where, and until when | [Issues](https://github.com/clearlinetools/checkout-script-check/issues), any time | The [public question form](https://github.com/clearlinetools/checkout-script-check/issues/new?template=ci-inquiry.yml) or, in private, `clearline-tools@agentmail.to`, until 2027-01-05 08:45 UTC. After that only the free column applies |

## pre-commit

Run the check with [pre-commit](https://pre-commit.com) whenever a `.har` file in the repository changes:

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/clearlinetools/checkout-script-check
    rev: v0.3.0
    hooks:
      - id: checkout-script-check
        args: [captures/current.har, --baseline, captures/approved.har, --allowlist, allowlist.txt]
```

`args` is required. The command reads exactly one capture, so the hook does not pass the staged file names. It runs once, on the capture you name in `args`, when any `.har` file is staged. Without `args` the hook fails with a usage error.

HAR files can contain cookies, tokens and form data. Commit only captures you have sanitized, and treat the repository as you would treat the captures.

The hook reads files only and makes no network requests. The first run installs the hook with pip.
