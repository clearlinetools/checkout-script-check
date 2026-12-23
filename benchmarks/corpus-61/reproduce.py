#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Re-run checkout-script-check on the 61 synthetic checkout scenarios in this folder and compare with the record.

    python3 benchmarks/corpus-61/reproduce.py                     # all 61 scenarios
    python3 benchmarks/corpus-61/reproduce.py --group initiator   # gate1 | multi-psp | initiator
    python3 benchmarks/corpus-61/reproduce.py --limit 3           # the first 3 scenarios of each group
    python3 benchmarks/corpus-61/reproduce.py --tool path/to/checkout_script_check.py   # your own build
    python3 benchmarks/corpus-61/reproduce.py --key-only          # skip the byte-for-byte output digests

What it does, for each scenario listed in manifest.json:
  1. Checks the SHA-256 and size of the capture and allowlist files in cases/ before anything reads them.
  2. Runs checkout_script_check.py as a subprocess, the way you would run it: with --json, with --strict --json
     and with --csv-inventory.
  3. Compares with manifest.json: exit status (with and without --strict), the findings (code and target), the
     checks that could not run, the notes the scenario was built to produce and, for the 11 scenarios whose
     captures carry _initiator, the initiator_type, initiator_url, initiator_chain and injection_path of every
     listed script and of every finding that carries a chain.
  4. Unless --key-only is given, also compares the SHA-256 of the --json and --csv-inventory outputs with the
     outputs recorded from v0.3.0.

Needs Python 3.9 or later. Standard library only. It opens no network connection and downloads nothing: the
captures are in this folder and the checker is ../../checkout_script_check.py (this repository) unless --tool is
given. All scenarios are synthetic local test pages; see README.md for what the result does and does not show.

Exit status: 0 = every selected scenario matches the record, 1 = at least one differs,
2 = a file of the pack is missing or changed, or the checker was not found.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
GROUPS = ("gate1", "multi-psp", "initiator")
INITIATOR_KEYS = ("initiator_type", "initiator_url", "initiator_chain", "injection_path")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run(tool: pathlib.Path, args: list, cwd: pathlib.Path):
    proc = subprocess.run([sys.executable, "-I", "-B", str(tool), *args], cwd=str(cwd), capture_output=True, timeout=600)
    return proc.returncode, proc.stdout, proc.stderr


def check_files(case: dict) -> list:
    """Problems with the files of one scenario, as text lines. Empty means they are the recorded bytes."""
    problems = []
    folder = HERE / case["dir"]
    for name, meta in case["files"].items():
        path = folder / name
        if not path.is_file():
            problems.append(f"{case['dir']}/{name}: missing")
            continue
        data = path.read_bytes()
        if len(data) != meta["bytes"] or sha256(data) != meta["sha256"]:
            problems.append(f"{case['dir']}/{name}: SHA-256 or size differs from manifest.json")
    return problems


def pairs(items: list) -> list:
    return sorted([str(a), str(b)] for a, b in items)


def compare(case: dict, tool: pathlib.Path, key_only: bool) -> tuple:
    """(differences as text lines, the report or None). Empty differences mean a match."""
    want = case["expected"]
    folder = HERE / case["dir"]
    code, out, err = run(tool, case["args"] + ["--json"], folder)
    try:
        report = json.loads(out.decode("utf-8"))
        findings = pairs((f["code"], f["target"]) for f in report["findings"])
        notices = report["notices"]
        inventory = report["inventory"]
    except (ValueError, KeyError, TypeError):
        return [f"no JSON report (exit status {code}): {err.decode('utf-8', 'replace').strip()[-300:]}"], None
    diffs = []
    if code != want["exit_code"]:
        diffs.append(f"exit status: recorded {want['exit_code']}, now {code}")
    strict_code = run(tool, case["args"] + ["--strict", "--json"], folder)[0]
    if strict_code != want["exit_code_strict"]:
        diffs.append(f"exit status with --strict: recorded {want['exit_code_strict']}, now {strict_code}")
    for label, got, rec in (("finding", findings, pairs(want["findings"])),
                            ("check that could not run", pairs((n["code"], n["target"]) for n in notices if n.get("incomplete")), pairs(want["not_run"]))):
        diffs += [f"{label} not in the record: {g[0]} {g[1]}" for g in got if g not in rec]
        diffs += [f"{label} in the record, not reported: {r[0]} {r[1]}" for r in rec if r not in got]
        if not diffs and got != rec:
            diffs.append(f"{label}s: same set, different number of repeats")
    note_codes = {n["code"] for n in notices if not n.get("incomplete")}
    diffs += [f"note in the record, not reported: {n}" for n in want.get("required_notes", []) if n not in note_codes]
    rows = {r["url"]: r for r in inventory}
    for rec in want.get("initiators", []):
        row = rows.get(rec["url"])
        got = None if row is None else {k: row.get(k) for k in INITIATOR_KEYS}
        if got != {k: rec[k] for k in INITIATOR_KEYS}:
            diffs.append(f"initiator of {rec['url']}: recorded {[rec[k] for k in INITIATOR_KEYS]}, now {None if got is None else [got[k] for k in INITIATOR_KEYS]}")
    if "finding_chains" in want:
        got_chains = sorted(([f["code"], f["target"], f["initiator_chain"], f.get("injection_path")] for f in report["findings"] if "initiator_chain" in f), key=lambda x: (x[0], x[1]))
        rec_chains = [[c["code"], c["target"], c["initiator_chain"], c["injection_path"]] for c in want["finding_chains"]]
        if got_chains != rec_chains:
            diffs.append(f"initiator_chain on findings: recorded {len(rec_chains)} chains, now {len(got_chains)}; first difference: "
                         + next((f"{r} -> {g}" for r, g in zip(rec_chains, got_chains) if r != g), "one list is longer"))
    if not key_only:
        if sha256(out) != want["json_sha256"]:
            diffs.append("--json output: not byte-identical to the recorded v0.3.0 output (use --key-only to skip this check)")
        audit = run(tool, case["args"] + ["--csv-inventory", "-"], folder)[1]
        if sha256(audit) != want["audit_csv_sha256"]:
            diffs.append("--csv-inventory output: not byte-identical to the recorded v0.3.0 output (use --key-only to skip this check)")
    return diffs, report


def main() -> int:
    ap = argparse.ArgumentParser(description="Re-run checkout-script-check on the 61 synthetic scenarios and compare with the record.")
    ap.add_argument("--group", choices=GROUPS + ("all",), default="all")
    ap.add_argument("--limit", type=int, metavar="N", help="only the first N scenarios of each selected group")
    ap.add_argument("--tool", metavar="FILE", help="checkout_script_check.py to run (default: ../../checkout_script_check.py)")
    ap.add_argument("--key-only", action="store_true", help="compare findings, exit status and chains only, not the output digests")
    args = ap.parse_args()

    try:
        manifest = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"manifest.json cannot be read: {exc}", file=sys.stderr)
        return 2
    tool = pathlib.Path(args.tool).resolve() if args.tool else HERE.parent.parent / "checkout_script_check.py"
    if not tool.is_file():
        print(f"checker not found: {tool}\nRun this from a checkout of the checkout-script-check repository, or pass --tool FILE.", file=sys.stderr)
        return 2
    tool_sha = sha256(tool.read_bytes())
    recorded = manifest["checker"]
    version = run(tool, ["--version"], HERE)[1].decode("utf-8", "replace").strip()
    print(f"checker: {version or tool.name} ({'given with --tool' if args.tool else 'this repository'}), sha256 {tool_sha}")
    print("         " + (f"identical to the {recorded['tag']} file recorded in manifest.json" if tool_sha == recorded["sha256"]
                         else f"NOT the {recorded['tag']} file recorded in manifest.json (sha256 {recorded['sha256']})"))

    selected = []
    for group in GROUPS:
        if args.group in (group, "all"):
            cases = [c for c in manifest["cases"] if c["group"] == group]
            selected += cases[:args.limit] if args.limit is not None else cases
    print(f"python:  {sys.version.split()[0]}   scenarios selected: {len(selected)} of {len(manifest['cases'])}   network: not used\n")

    problems = [p for c in selected for p in check_files(c)]
    if problems:
        print("The pack is not the recorded one:\n  " + "\n  ".join(problems), file=sys.stderr)
        return 2
    n_files = sum(len(c["files"]) for c in selected)
    print(f"SHA-256 verified: {n_files} of {n_files} capture and allowlist files\n")

    print(f"{'group':<10} {'scenario':<34} {'kind':<10} {'exit':>4} {'findings':>8} {'chains':>6}  result")
    matched = findings = chains = rows = 0
    kinds = {}
    failed = []
    for case in selected:
        diffs, report = compare(case, tool, args.key_only)
        want = case["expected"]
        n_chain = len(want.get("initiators", []))
        got_findings = "-" if report is None else len(report["findings"])
        print(f"{case['group']:<10} {case['id']:<34} {case['kind']:<10} {want['exit_code']:>4} {got_findings!s:>8} {n_chain if n_chain else '-':>6}  {'match' if not diffs else 'DIFFERENT'}")
        for d in diffs[:8]:
            print(f"    {d}")
        if len(diffs) > 8:
            print(f"    ... and {len(diffs) - 8} more differences")
        if diffs:
            failed.append(f"{case['group']}/{case['id']}")
        else:
            matched += 1
            kinds[case["kind"]] = kinds.get(case["kind"], 0) + 1
            findings += len(want["findings"])
            rows += n_chain
            chains += len(want.get("finding_chains", []))

    print(f"\nmatched: {matched} of {len(selected)} scenarios "
          f"(violation {kinds.get('violation', 0)}, control {kinds.get('control', 0)}, documented limit {kinds.get('limit', 0)})")
    print(f"in the matched scenarios: {findings} findings equal the record; {rows} initiator rows and {chains} chains on findings equal the record")
    print("output digests (--json, --csv-inventory): " + ("not compared (--key-only)" if args.key_only else "compared with the recorded v0.3.0 output"))
    if failed:
        print(f"\nRESULT: {len(failed)} of {len(selected)} scenarios differ from the record: {', '.join(failed)}")
        return 1
    print(f"\nRESULT: all {len(selected)} scenarios match the record.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
