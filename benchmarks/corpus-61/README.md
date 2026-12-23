# corpus-61: checkout-script-check on 61 synthetic checkout scenarios, reproducible

This folder holds every browser capture behind the test numbers quoted for checkout-script-check
v0.3.0, with the command line and the expected result of each one, and a script that re-runs them
all and compares.

All 61 scenarios are **synthetic test pages served from the recording machine itself**
(`127.0.0.1` and `*.localhost`). None is a capture of a real shop, a real payment provider or a
real customer session. See "What this does and does not show" before quoting any number.

## Reproduce it

You need Python 3.9 or later. Nothing to install, no account, no network access. It was run on
Linux only (Python 3.9, 3.11, 3.12 and 3.13). The files are compared byte for byte, so a checkout
that converts line endings would make the script stop with exit status 2; that was not tried.

```sh
git clone https://github.com/clearlinetools/checkout-script-check
cd checkout-script-check
python3 benchmarks/corpus-61/reproduce.py
```

The full run took about 10 seconds on a 4-CPU cloud machine on 2026-12-23. Other ways to run it:

```sh
python3 benchmarks/corpus-61/reproduce.py --group initiator   # gate1 | multi-psp | initiator
python3 benchmarks/corpus-61/reproduce.py --limit 3           # first 3 scenarios of each group
python3 benchmarks/corpus-61/reproduce.py --tool path/to/checkout_script_check.py   # your own build
python3 benchmarks/corpus-61/reproduce.py --key-only          # findings, exit status and chains only
```

For each scenario the script:

1. Checks the size and SHA-256 of the capture and allowlist files against `manifest.json`.
2. Runs `checkout_script_check.py` on them as a subprocess, with `--json`, with `--strict --json`
   and with `--csv-inventory -`.
3. Compares the exit status (with and without `--strict`), every finding (code and target), the
   checks that could not run, and, for the 11 scenarios whose captures carry `_initiator`, the
   `initiator_type`, `initiator_url`, `initiator_chain` and `injection_path` of every listed
   script and of every finding that carries a chain.
4. Compares the SHA-256 of the `--json` and `--csv-inventory` outputs with the outputs recorded
   from v0.3.0 (skipped with `--key-only`).

It exits 0 when every selected scenario matches, 1 when at least one differs, and 2 when a file of
the pack is missing or changed or the checker is not found. It opens no network connection: the
runs logged for this pack were made in a network namespace without any interface.

End of the output of the full run on 2026-12-23:

```text
checker: checkout-script-check 0.3.0 (this repository), sha256 6652b3e30a03022a35aed2425df55433ad0d0eaf76e724bbfa20a52df73752a8
         identical to the v0.3.0 file recorded in manifest.json
python:  3.13.18   scenarios selected: 61 of 61   network: not used

SHA-256 verified: 165 of 165 capture and allowlist files
...
matched: 61 of 61 scenarios (violation 40, control 19, documented limit 2)
in the matched scenarios: 82 findings equal the record; 73 initiator rows and 17 chains on findings equal the record
output digests (--json, --csv-inventory): compared with the recorded v0.3.0 output

RESULT: all 61 scenarios match the record.
```

## What is in it

| Group | Scenarios | With a planted change | Clean controls | Documented limits | HAR files | Requests | Requests with `_initiator` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `gate1`: one page, one local server | 30 | 20 | 10 | 0 | 42 | 131 | 0 |
| `multi-psp`: a checkout with frames and scripts on seven origins | 20 | 12 | 6 | 2 | 40 | 720 | 0 |
| `initiator`: the same checkout, recorded with who-loaded-what data | 11 | 8 | 3 | 0 | 22 | 383 | 383 |
| **Total** | **61** | **40** | **19** | **2** | **104** | **1,234** | **383** |

Result of v0.3.0, which is what `reproduce.py` re-checks:

- **40 scenarios with a planted change:** all 40 end with exit status 1, and their 82 findings are
  the expected ones (26 in `gate1`, 28 in `multi-psp`, 28 in `initiator`), with none extra and
  none missing.
- **19 clean controls:** all 19 end with exit status 0 and no finding. Two of them (`D1`, a
  warm-cache capture whose scripts have no bodies, and `F2`, a script whose bytes the recorder
  re-encoded) report "could not be checked" notices and end with 1 under `--strict`. That is the
  intended behaviour and is part of the record.
- **2 documented limits (`L1`, `L2`):** a change was planted and the checker reports nothing.
  These are misses that the README lists under Limits (content changed inside an approved
  cross-origin frame; an `<iframe srcdoc>` added). They are in the corpus so that the miss is
  visible, and they count as "matches the record", not as detections.
- **Injection chains:** in the 11 `initiator` scenarios, 73 script rows have the loader, the whole
  chain and the path (`parser` 33, `first_party_script` 23, `third_party_script` 17; longest chain
  3) that the test pages were built to produce, and the 17 findings about unapproved or new
  scripts and frames each carry a chain that ends at the payment page.

## What this does and does not show

- **These are synthetic local tests, not real shops.** Every page, script and "payment provider"
  was written for the test and served from the recording machine. Hosts such as
  `psp-a.localhost`, and file names in `gate1` such as `stripe-v3.js` or `adyen-checkout.js`, are
  labels on placeholder files a few lines long. No code, page or data of any payment company or
  merchant is included, and none of them was involved.
- **It is not a PCI DSS pass or fail.** The checker lists scripts, frames and header changes as
  evidence a reviewer or assessor can read for Requirements 6.4.3 and 11.6.1. A scenario that
  "passes" here says the checker printed what was expected on that capture. Whether a real payment
  page meets the standard is decided by the entity and its assessor, on the real page.
- **`reproduce.py` shows that the checker gives the recorded output on the recorded bytes.** How
  far the record is independent of the checker differs by group:
  - `multi-psp`: the expected findings are the answer key in the script that builds the test
    pages. 19 of the 20 scenarios and 22 of the 28 findings were written before the checker was
    first scored on the captures. `S1` and its 6 findings were added after that run, combined
    from the expected values of `A1`, `C1` and `B2`. On the first run 2 scenarios disagreed:
    for `C3` the test page was fixed and the expected value kept; for `D1` the list of scripts
    without a body was corrected from 7 to 6 from the captures.
  - `initiator`: the 73 loader rows were written from how the pages are built, not from the
    recorded captures. 7 of the 11 scenarios reuse the expected findings of `multi-psp`, on
    which the checker had already been scored. When the expected findings of the 4 new
    scenarios (`N1`–`N4`) were written is not recorded.
  - `gate1`: only the label (change planted or not) is independent. The finding codes come from
    the checker's earlier runs and the finding targets from its run on this recording.
- **The checker and the scenarios have the same author.** We wrote the tool, chose which changes
  to plant and wrote the expected results. The `gate1` set was used while the rules were
  designed. A change we did not think of is not in the corpus. The numbers above are not a
  detection rate for attacks in the wild.
- **61 scenarios are not 61 independent designs.** Seven of the 11 `initiator` scenarios (`A0`,
  `C1`, `C2`, `C3`, `E1`, `I1`, `S1`) are new recordings of scenarios that are also in
  `multi-psp`, made again so that the captures carry `_initiator`. Counted by design there are 54.
- **One browser, one recording method.** Everything was recorded with headless Chromium
  159.0.8154.112 on Linux. The `initiator` captures are Playwright HAR files into which the
  initiator of each request was merged from the DevTools Protocol; a HAR saved by hand from the
  DevTools Network panel was not tested, nor was Firefox or Safari.
- **The `gate1` captures here were recorded again on 2026-12-23**, with the same generator as the
  earlier measurements (only the path of the browser binary was changed), because the earlier
  recordings were not stored. Their URLs carry the random port of that run. They are minimal HAR files written by the generator from the DevTools
  Protocol (URL, status, response headers and body only), not a browser's HAR export.
- **The lab captures are slimmed.** In the `multi-psp` and `initiator` HAR files the fields the
  checker does not read were removed (request headers other than `Referer` and `Sec-Fetch-Dest`,
  cookies, timings, sizes, server address; the list is in `manifest.json`) and the JSON is
  written without indentation. Bodies, response headers, URLs, dates and `_initiator` are as
  recorded. Before and after slimming, the checker's exit status and its text, JSON, CSV, audit
  CSV and SARIF outputs were byte-identical for all 61 scenarios. The HTML and Markdown evidence
  reports are not part of this corpus.
- **One of the 17 chains on findings has no independent expected value.** The chain of the
  unapproved frame in `initiator/S1` is the checker's own output; the other 16 equal the loader
  rows described above.
- **A capture shows one page load.** Nothing here measures scripts that load only for some
  visitors or steps, and a capture is not a replacement for monitoring real sessions.

## Files

| File | Contents |
| --- | --- |
| `reproduce.py` | The script above. Python standard library only. MIT. |
| `manifest.json` | Checker tag and SHA-256, per-group counts and how each group was recorded, and for each scenario its files (size, SHA-256), command-line arguments and expected result. |
| `cases/gate1/<ID>/` | `current.har`, `allowlist.json` and, for 12 scenarios, `baseline.har`. `F01`–`F20` have a planted change, `C01`–`C10` are controls. |
| `cases/multi-psp/<ID>/` | `current.har`, `baseline.har`, `allowlist.txt`. |
| `cases/initiator/<ID>/` | `current.har`, `baseline.har`, `allowlist.txt`; every request carries `_initiator`. |

168 files, 1.6 MB. To look at one scenario by hand:

```sh
cd benchmarks/corpus-61/cases/initiator/N2-three-hop-chain
python3 ../../../../../checkout_script_check.py current.har --baseline baseline.har --allowlist allowlist.txt
```

Everything in this folder is under the repository's [MIT license](../../LICENSE).

This corpus and the tool were built with AI assistance. We maintain checkout-script-check.
