import base64
import contextlib
import csv
import hashlib
import html.parser
import io
import json
import os
import pathlib
import re
import tempfile
import unittest

import checkout_script_check as csc

SHOP = "https://shop.example"
APP = "window.app = 1;"
HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self' 'nonce-aaa'",
    "Strict-Transport-Security": "max-age=63072000",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin",
    "Permissions-Policy": "camera=()",
}


def sha384(text):
    return "sha384-" + base64.b64encode(hashlib.sha384(text.encode()).digest()).decode()


APP_TAG = f'<script src="/app.js" integrity="{sha384(APP)}"></script>'


def script(url, body, **response):
    return {
        "_resourceType": "script",
        "request": {"method": "GET", "url": url},
        "response": {"status": 200, "headers": [], "content": {"mimeType": "application/javascript", "text": body}, **response},
    }


def har(html=APP_TAG, scripts=None, headers=None):
    document = {
        "_resourceType": "document",
        "request": {"method": "GET", "url": f"{SHOP}/checkout"},
        "response": {
            "status": 200,
            "headers": [{"name": k, "value": v} for k, v in (HEADERS if headers is None else headers).items()],
            "content": {"mimeType": "text/html", "text": html},
        },
    }
    scripts = [script(f"{SHOP}/app.js", APP)] if scripts is None else scripts
    return json.dumps({"log": {"version": "1.2", "entries": [document, *scripts]}})


def codes(report):
    return [f["code"] for f in report["findings"]]


class EngineTests(unittest.TestCase):
    def test_hardened_checkout_has_no_findings(self):
        report = csc.analyze(har(), har(), "/app.js")
        self.assertEqual(codes(report), [])
        self.assertEqual(report["verdict"], "no_findings")
        self.assertFalse(any(n["incomplete"] for n in report["notices"]))
        self.assertEqual(report["inventory"][0]["observed_sha384"], sha384(APP))

    def test_runtime_script_is_unauthorized(self):
        pixel = "https://pixel.example/p.js"
        report = csc.analyze(har(scripts=[script(f"{SHOP}/app.js", APP), script(pixel, "track()")]), None, "/app.js")
        self.assertEqual([(f["code"], f["target"]) for f in report["findings"]], [("unauthorized_dynamic_script", pixel)])

    def test_sri_missing_and_mismatched(self):
        self.assertEqual(codes(csc.analyze(har('<script src="/app.js"></script>'))), ["missing_sri"])
        self.assertEqual(codes(csc.analyze(har(f'<script src="/app.js" integrity="{sha384("x")}"></script>'))), ["sri_hash_mismatch"])

    def test_csp_weaknesses(self):
        cases = {
            "script-src 'self' 'unsafe-inline' 'unsafe-eval'": ["csp_unsafe_inline", "csp_unsafe_eval"],
            "script-src *": ["csp_wildcard"],
            "img-src *": ["missing_script_src"],
            "script-src 'nonce-x' 'strict-dynamic' https: 'unsafe-inline'": [],
            "script-src * 'unsafe-inline', script-src 'self'": [],
        }
        for policy, expected in cases.items():
            with self.subTest(policy):
                self.assertEqual(codes(csc.analyze(har(headers={"content-security-policy": policy}))), expected)
        self.assertEqual(codes(csc.analyze(har(headers={}))), ["missing_csp"])

    def test_header_drift(self):
        for name in HEADERS:
            with self.subTest(name):
                removed = csc.analyze(har(headers={k: v for k, v in HEADERS.items() if k != name}), har(), "/app.js")
                self.assertIn(("header_removed_11_6_1", name.lower()), [(f["code"], f["target"]) for f in removed["findings"]])
                changed = csc.analyze(har(headers={**HEADERS, name: HEADERS[name] + " x"}), har(), "/app.js")
                self.assertEqual(codes(changed), ["header_changed_11_6_1"])
        fresh = {**HEADERS, "Content-Security-Policy": HEADERS["Content-Security-Policy"].replace("aaa", "bbb")}
        self.assertEqual(codes(csc.analyze(har(headers=fresh), har(), "/app.js")), [])

    def test_script_and_inline_drift(self):
        body = csc.analyze(har("<p>", [script(f"{SHOP}/app.js", "evil()")]), har("<p>"), "/app.js")
        self.assertEqual(codes(body), ["script_tampered_11_6_1"])
        new = csc.analyze(har(scripts=[script(f"{SHOP}/app.js", APP), script(f"{SHOP}/new.js", "1")]), har(), "/*")
        self.assertEqual(codes(new), ["new_script_11_6_1"])
        inline = csc.analyze(har(APP_TAG + "<script>a();evil()</script>"), har(APP_TAG + "<script>a()</script>"), "/app.js")
        self.assertEqual(codes(inline), ["inline_script_changed_11_6_1"])

    def test_missing_body_is_not_hashed(self):
        report = csc.analyze(har(scripts=[script(f"{SHOP}/app.js", "")]), har(), "/app.js")
        self.assertEqual(report["inventory"][0]["observed_sha384"], "")
        self.assertIn("script_body_not_captured", [n["code"] for n in report["notices"] if n["incomplete"]])

    def test_allowlist_wildcard_cannot_cross_the_host(self):
        with self.assertRaises(csc.InputError):
            csc.parse_allowlist("https://cdn.example*")
        allow = csc.parse_allowlist("https://cdn.example/*")
        self.assertTrue(allow.allows("https://cdn.example/a.js"))
        self.assertFalse(allow.allows("https://cdn.example.evil.test/a.js"))


PSP = "https://pay.psp.example"
FRAME = f"{PSP}/hosted-fields/frame.html"


def sent(url, body, kind, headers):
    return {
        "_resourceType": kind,
        "request": {"method": "GET", "url": url, "headers": [{"name": k, "value": v} for k, v in headers.items()]},
        "response": {"status": 200, "headers": [], "content": {"mimeType": "text/html" if kind == "document" else "application/javascript", "text": body}},
    }


def framed(frame_url=FRAME, inner="window.psp = 1;", dest="iframe"):
    return [
        script(f"{SHOP}/app.js", APP),
        sent(frame_url, '<script src="frame.js"></script>', "document", {"Sec-Fetch-Dest": dest, "Referer": f"{SHOP}/"}),
        sent(frame_url.rsplit("/", 1)[0] + "/frame.js", inner, "script", {"Sec-Fetch-Dest": "script", "Referer": frame_url}),
    ]


class V011Tests(unittest.TestCase):
    def test_sri_uses_wire_bytes_for_legacy_charsets(self):
        text = "var label = 'Zahlung für 5 €';"
        wire = text.encode("cp1252")
        wire_sri = "sha384-" + base64.b64encode(hashlib.sha384(wire).digest()).decode()
        tag = f'<script src="/app.js" integrity="{wire_sri}"></script>'

        def served(charset, body=text):
            return [script(f"{SHOP}/app.js", body, headers=[{"name": "Content-Type", "value": f"text/javascript; charset={charset}"}])]

        latin = csc.analyze(har(tag, served("ISO-8859-1")), None, "/app.js")
        self.assertEqual(codes(latin), [])
        self.assertEqual(latin["inventory"][0]["observed_sha384"], wire_sri)
        sjis = csc.analyze(har(tag, served("Shift_JIS")), None, "/app.js")
        self.assertEqual(codes(sjis), [])
        self.assertEqual([(n["code"], n["target"]) for n in sjis["notices"] if n["incomplete"]], [("script_body_transcoded", f"{SHOP}/app.js")])
        utf8_tag = f'<script src="/app.js" integrity="{sha384(text)}"></script>'
        self.assertEqual(codes(csc.analyze(har(utf8_tag, served("utf-8")), None, "/app.js")), [])
        self.assertEqual(codes(csc.analyze(har(utf8_tag, served("utf-8", text + "x")), None, "/app.js")), ["sri_hash_mismatch"])

    def test_cross_origin_frame_is_judged_as_a_frame(self):
        unapproved = csc.analyze(har(scripts=framed()), None, "/app.js")
        self.assertEqual([(f["code"], f["requirement"], f["target"]) for f in unapproved["findings"]], [("unauthorized_frame", "6.4.3", FRAME)])
        approved = csc.analyze(har(scripts=framed()), None, f"/app.js\n{PSP}/hosted-fields/*")
        self.assertEqual(codes(approved), [])
        self.assertEqual([(r["url"], r["kind"], r["authorized"]) for r in approved["inventory"]], [
            (f"{SHOP}/app.js", "external_static", "yes"), (FRAME, "frame_document", "yes"), (f"{PSP}/hosted-fields/frame.js", "external_frame", "yes")])
        self.assertFalse(any(n["incomplete"] or n["code"] == "multiple_documents" for n in approved["notices"]))
        legacy = csc.analyze(har(scripts=framed(dest="")), None, f"/app.js\n{FRAME}")
        self.assertEqual([(f["code"], f["target"]) for f in legacy["findings"]], [("unauthorized_dynamic_script", f"{PSP}/hosted-fields/frame.js")])

    def test_frame_drift(self):
        allow = f"/app.js\n{PSP}/hosted-fields/*\nhttps://evil.example/*"
        baseline = har(scripts=framed())
        self.assertEqual(codes(csc.analyze(har(scripts=framed(inner="window.psp = 2;")), baseline, allow)), [])
        evil = "https://evil.example/pay.html"
        injected = csc.analyze(har(scripts=framed() + framed(evil)[1:]), baseline, allow)
        self.assertEqual([(f["code"], f["target"], f["detail"]) for f in injected["findings"]], [("new_frame_origin_11_6_1", "https://evil.example", evil)])

    def test_query_only_change_is_a_note(self):
        def page(v):
            return har(f'<script src="/app.js?v={v}" integrity="{sha384(APP)}"></script>', [script(f"{SHOP}/app.js?v={v}", APP)])

        same = csc.analyze(page(124), page(123), "/app.js?v=*")
        self.assertEqual(codes(same), [])
        self.assertEqual([n["detail"] for n in same["notices"] if n["code"] == "script_query_changed"], [f"{SHOP}/app.js?v=123 -> {SHOP}/app.js?v=124"])
        changed = har('<script src="/app.js?v=124"></script>', [script(f"{SHOP}/app.js?v=124", APP + "steal()")])
        self.assertEqual(codes(csc.analyze(changed, page(123), "/app.js?v=*")), ["missing_sri", "new_script_11_6_1", "script_removed_11_6_1"])

    def test_two_top_level_pages_need_a_page_url(self):
        entries = [sent(f"{SHOP}/cart", "<p>", "document", {"Sec-Fetch-Dest": "document"}),
                   sent(f"{SHOP}/checkout", APP_TAG, "document", {"Sec-Fetch-Dest": "document"}), script(f"{SHOP}/app.js", APP)]
        current = json.dumps({"log": {"entries": entries}})
        first = csc.analyze(current, None, "/app.js")
        self.assertEqual(first["page_url"], f"{SHOP}/cart")
        self.assertTrue(next(n for n in first["notices"] if n["code"] == "page_not_selected")["incomplete"])
        chosen = csc.analyze(current, None, "/app.js", f"{SHOP}/checkout")
        self.assertNotIn("page_not_selected", [n["code"] for n in chosen["notices"]])


class CliTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = pathlib.Path(folder.name)

    def file(self, name, content):
        path = self.dir / name
        path.write_text(content, encoding="utf-8")
        return str(path)

    def run_cli(self, *args):
        out, err = io.TextIOWrapper(io.BytesIO(), encoding="utf-8"), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = csc.main(list(args))
        out.flush()
        return status, out.buffer.getvalue().decode("utf-8"), err.getvalue()

    def test_exit_codes(self):
        clean, allow = self.file("clean.har", har()), self.file("allow.txt", "/app.js\n")
        self.assertEqual(self.run_cli(clean, "--baseline", clean, "--allowlist", allow, "--strict")[0], 0)
        self.assertEqual(self.run_cli(self.file("weak.har", har(headers={})))[0], 1)
        self.assertEqual(self.run_cli(clean)[0], 0)
        self.assertEqual(self.run_cli(clean, "--strict")[0], 1, "no allowlist: authorization was not evaluated")

    def test_unreadable_input_exits_2(self):
        clean = self.file("clean.har", har())
        binary = self.dir / "binary.har"
        binary.write_bytes(b"\xff\xfe\x00")
        for args in (
            [str(self.dir / "none.har")], [self.file("bad.har", "{")], [str(binary)],
            [clean, "--baseline", self.file("empty.har", "")], [clean, "--allowlist", self.file("empty.txt", "\n")],
            [clean, "--allowlist", self.file("bad.txt", "cdn.example")], [clean, "--csv", clean], [clean, "--json", "--csv", "-"],
        ):
            with self.subTest(args[1:]):
                status, out, err = self.run_cli(*args)
                self.assertEqual((status, out), (2, ""))
                self.assertTrue(err.startswith("error: "))
        self.assertEqual(pathlib.Path(clean).read_text(encoding="utf-8"), har())

    def test_json_and_csv(self):
        path, out_csv = self.file("a.har", har('<script src="/a,b.js" integrity="=1+1"></script>', [])), str(self.dir / "out.csv")
        status, out, _ = self.run_cli(path, "--json", "--csv", out_csv)
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(out)["page_url"], f"{SHOP}/checkout")
        with open(out_csv, encoding="utf-8", newline="") as f:
            header, row = csv.reader(f)
        self.assertEqual(",".join(header), "url,kind,authorized,sri_attribute,observed_sha384,business_justification_placeholder")
        self.assertEqual(row, [f"{SHOP}/a,b.js", "external_static", "not_evaluated", "'=1+1", "", csc.JUSTIFICATION_PLACEHOLDER])

    def test_sarif(self):
        path = self.file("weak.har", har(headers={}))
        status, out, err = self.run_cli(path, "--sarif", "-")
        log = json.loads(out)
        driver, results = log["runs"][0]["tool"]["driver"], log["runs"][0]["results"]
        self.assertEqual((status, log["version"]), (1, "2.1.0"))
        self.assertEqual([(r["ruleId"], r["level"]) for r in results], [("missing_csp", "error"), ("allowlist_not_supplied", "note")])
        for r in results:
            self.assertEqual(driver["rules"][r["ruleIndex"]]["id"], r["ruleId"])
        self.assertIn("FAIL [6.4.3] missing_csp", err)

    def test_summary_neutralizes_control_characters_and_log_commands(self):
        path = self.file("a.har", har(headers={"content-security-policy": "::error::x; script-src *; x \u001b[2J\u0085 ##[error]"}))
        out = self.run_cli(path)[1]
        self.assertIn("\\u001b[2J\\u0085", out)
        self.assertNotIn("\u001b", out)
        self.assertNotIn("##[", out)
        self.assertFalse([line for line in out.splitlines() if line.lstrip().startswith("::")])
        self.assertNotIn("PCI compliant", out)

    def test_action_passes_inputs_through_the_environment(self):
        action = (pathlib.Path(__file__).parent / "action.yml").read_text(encoding="utf-8")
        command = action.split("run: |", 1)[1]
        self.assertNotIn("${{", command)
        declared = set(re.findall(r"^  ([a-z-]+):$", action.split("\nruns:")[0].split("\ninputs:")[1], re.MULTILINE))
        self.assertEqual(declared, set(re.findall(r"\$\{\{ inputs\.([a-z-]+) \}\}", action)))


# ---------- v0.2.0 ----------

PSP = "https://pay.psp.example"
HOSTILE = '"><img src=x onerror=alert(1)><script>alert(2)</script>'


def framed_har(note_page=""):
    frame = {"_resourceType": "document", "startedDateTime": "2026-12-22T10:00:01Z",
             "request": {"method": "GET", "url": f"{PSP}/fields", "headers": [{"name": "Sec-Fetch-Dest", "value": "iframe"}, {"name": "Referer", "value": f"{SHOP}/"}]},
             "response": {"status": 200, "headers": [], "content": {"mimeType": "text/html", "text": "<p>"}}}
    inner = script(f"{PSP}/hosted.js", "window.psp = 1;")
    inner["request"]["headers"] = [{"name": "Referer", "value": f"{PSP}/fields"}]
    capture = json.loads(har(APP_TAG + "<script>boot()</script>" + note_page, [script(f"{SHOP}/app.js", APP), script("https://tags.example/t.js", "tag()"), frame, inner]))
    capture["log"]["creator"] = {"name": "Recorder <b>", "version": "1.0"}
    capture["log"]["entries"][0]["startedDateTime"] = "2026-12-22T10:00:00Z"
    return json.dumps(capture)


class Elements(html.parser.HTMLParser):
    def __init__(self, source):
        super().__init__(convert_charrefs=True)
        self.tags, self.attrs, self.text = [], [], []
        self.feed(source)

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attrs += [name for name, _ in attrs]

    def handle_data(self, data):
        self.text.append(data)


class V020AllowlistNotes(unittest.TestCase):
    def test_note_after_white_space_and_hash_becomes_the_justification(self):
        allow = "\n".join([
            "# A comment line is not a justification for the next entry",
            "/app.js # First-party bundle, CHG-1042",
            "https://tags.example/*\t#  Tag manager,   SEC-77  ",
            f"{PSP}/fields # PSP hosted fields",
            f"{sha384('boot()')} # Inline boot script",
        ])
        report = csc.analyze(framed_har(), None, allow)
        self.assertEqual([(r["url"], r["authorized"], r.get("justification")) for r in report["inventory"]], [
            (f"{SHOP}/app.js", "yes", "First-party bundle, CHG-1042"),
            ("https://tags.example/t.js", "yes", "Tag manager, SEC-77"),
            (f"{SHOP}/checkout#inline-script-1", "yes", "Inline boot script"),
            (f"{PSP}/fields", "yes", "PSP hosted fields"),
            (f"{PSP}/hosted.js", "yes", "PSP hosted fields"),  # inside the approved frame
        ])
        rows = list(csv.reader(io.StringIO(csc.inventory_csv(report), newline="")))
        self.assertEqual(rows[0], list(csc.CSV_COLUMNS))
        self.assertEqual([r[5] for r in rows[1:]], ["First-party bundle, CHG-1042", "Tag manager, SEC-77", "Inline boot script", "PSP hosted fields", "PSP hosted fields"])

    def test_entries_without_notes_behave_as_in_v0_1_1(self):
        report = csc.analyze(framed_har(), None, f"/app.js\nhttps://tags.example/*\n{PSP}/fields")
        self.assertTrue(all("justification" not in r for r in report["inventory"]))
        self.assertEqual({row.split(",")[-1] for row in csc.inventory_csv(report).strip().split("\r\n")[1:]}, {csc.JUSTIFICATION_PLACEHOLDER})
        # A "#" with no white space before it is a URL fragment, as before.
        allow = csc.parse_allowlist("https://cdn.example/a.js#frag\n/b.js#")
        self.assertEqual((allow.exact, allow.notes), ({"https://cdn.example/a.js", "http://page.invalid/b.js"}, {}))

    def test_precedence_and_cleaning(self):
        allow = csc.parse_allowlist("\n".join([
            "https://cdn.example/* # whole CDN",
            "https://cdn.example/lib/* # library folder",
            "https://cdn.example/lib/a.js",
            "https://cdn.example/lib/b.js # exact \x07bell\u0085 and\u2028 # second hash",
            "https://cdn.example/lib/b.js # a later duplicate loses",
        ]))
        self.assertEqual(allow.justification("https://cdn.example/lib/b.js"), "exact bell and # second hash")
        self.assertEqual(allow.justification("https://cdn.example/lib/a.js"), "whole CDN")  # exact entry has no note: first matching /* entry
        self.assertEqual(allow.justification("https://cdn.example/x.js"), "whole CDN")
        self.assertEqual(allow.justification("https://other.example/x.js"), "")

    def test_json_entries_with_justification(self):
        source = json.dumps({"allowed_scripts": ["/app.js # inline note", {"url": "https://tags.example/t.js", "justification": "line one\nline two"}, {"url": f"{PSP}/fields"}]})
        report = csc.analyze(framed_har(), None, source)
        self.assertEqual([r.get("justification") for r in report["inventory"]], ["inline note", "line one line two", None, None, None])
        for bad in ('[{"justification": "no url"}]', '[{"url": 1}]', '[{"url": "/a.js", "justification": 1}]', "[1]"):
            with self.assertRaises(csc.InputError):
                csc.parse_allowlist(bad)

    def test_formula_like_note_is_neutralized_in_csv(self):
        report = csc.analyze(framed_har(), None, '/app.js # =HYPERLINK("http://x","y")')
        self.assertIn(',"\'=HYPERLINK(""http://x"",""y"")"\r\n', csc.inventory_csv(report))


class V020Reports(CliTests):
    def setUp(self):
        super().setUp()
        self.addCleanup(os.environ.pop, "SOURCE_DATE_EPOCH", None)
        os.environ["SOURCE_DATE_EPOCH"] = "1798000000"

    def reports(self, *extra, current=None, allow=None):
        current = self.file("current.har", framed_har() if current is None else current)
        args = [current, "--html-report", str(self.dir / "e.html"), "--markdown-report", str(self.dir / "e.md"), *extra]
        if allow is not None:
            args += ["--allowlist", self.file("allow.txt", allow)]
        status = self.run_cli(*args)[0]
        return status, (self.dir / "e.html").read_text(encoding="utf-8"), (self.dir / "e.md").read_text(encoding="utf-8")

    def test_html_report_is_self_contained_and_complete(self):
        baseline = json.loads(framed_har())
        baseline["log"]["entries"][0]["response"]["headers"].append({"name": "X-Frame-Options", "value": "SAMEORIGIN"})
        del baseline["log"]["entries"][3:]
        status, page, md = self.reports("--baseline", self.file("baseline.har", json.dumps(baseline)), allow=f"/app.js # First-party bundle\n{sha384('boot()')}")
        self.assertEqual(status, 1)
        doc = Elements(page)
        self.assertEqual(set(doc.tags) - {"html", "head", "meta", "title", "style", "body", "header", "h1", "h2", "p", "section", "strong", "ul", "li", "div", "table",
                                           "caption", "thead", "tbody", "tr", "th", "td", "code", "span", "footer"}, set())
        self.assertEqual((doc.tags.count("script"), doc.tags.count("style")), (0, 1))
        self.assertEqual(set(doc.attrs) - {"lang", "charset", "http-equiv", "content", "name", "class", "scope", "aria-label"}, set())
        self.assertNotRegex(page, r"(?i)https?://[^<]*\.(css|js|png|svg|woff)[\"')]|url\(|@import|<link|<img|<a\s|\son[a-z]+=")
        css_hash = base64.b64encode(hashlib.sha256(csc.REPORT_CSS.encode()).digest()).decode()
        self.assertIn(f"default-src 'none'; style-src 'sha256-{css_hash}'; base-uri 'none'; form-action 'none'", page)
        self.assertIn(f"<style>{csc.REPORT_CSS}</style>", page)
        text = " ".join(" ".join(doc.text).split())
        for expected in (
            "FINDINGS: 4", "not a PCI DSS compliance decision", "2026-12-23T04:26:40Z", "checkout-script-check 0.3.0", f"{SHOP}/checkout",
            hashlib.sha256((self.dir / "current.har").read_bytes()).hexdigest(), "2026-12-22T10:00:00Z", "Recorder <b> 1.0",
            "3. Requirement 6.4.3: scripts on the payment page", "First-party bundle (from the allowlist)", csc.JUSTIFICATION_PLACEHOLDER,
            "4. Cross-origin frames", f"{PSP}/hosted.js", "New origin", "5. Requirement 11.6.1: security headers and script changes",
            "x-frame-options DENY, SAMEORIGIN DENY Changed", "unauthorized_dynamic_script", "new_frame_origin_11_6_1", "8. Review record", "Exit status of the command 1",
        ):
            self.assertIn(expected, text)
        for line in csc.LIMITS:
            self.assertIn(line, text)
        self.assertNotRegex(text, r"(?i)\bcompliant\b|\bpassed\b|certif")
        for heading in ("### Findings", "### 6.4.3: scripts on the payment page", "### Cross-origin frames", "### 11.6.1: security headers", "### Limits"):
            self.assertIn(heading, md)
        self.assertIn("| `x-frame-options` | `DENY, SAMEORIGIN` | `DENY` | Changed |", md)

    def test_clean_capture_and_unrun_checks_are_worded_carefully(self):
        allow = f"/app.js\nhttps://tags.example/t.js\n{PSP}/fields\n{sha384('boot()')}"
        status, page, md = self.reports("--baseline", self.file("baseline.har", framed_har()), allow=allow)
        self.assertEqual(status, 0)
        self.assertIn("NO FINDINGS in the checks that ran</strong>", page)
        self.assertIn("**NO FINDINGS in the checks that ran**", md)
        status, page, md = self.reports("--strict")
        self.assertEqual(status, 1)
        self.assertIn("NO FINDINGS in the checks that ran. Some checks did NOT run.", page)
        self.assertIn("allowlist_not_supplied", page)
        self.assertIn("No baseline was supplied", md)
        self.assertIn("| Exit status | 1 (strict mode on) |", md)

    def test_untrusted_text_is_escaped_in_html(self):
        hostile = f'<script src="/h.js" integrity="{csc.html.escape(HOSTILE)}"></script><script src="data:text/javascript,{csc.html.escape(HOSTILE)}"></script>'
        current = json.loads(framed_har(hostile))
        current["log"]["entries"][0]["response"]["headers"].append({"name": "Referrer-Policy", "value": HOSTILE + "\u202e\x00"})
        current["log"]["entries"][0]["startedDateTime"] = HOSTILE
        name = "cur <img src=x onerror=alert(3)>.har"
        (self.dir / name).write_text(json.dumps(current), encoding="utf-8")
        status = self.run_cli(str(self.dir / name), "--html-report", str(self.dir / "e.html"), "--allowlist", self.file("allow.txt", f"/app.js # {HOSTILE} </style>"))[0]
        page = (self.dir / "e.html").read_text(encoding="utf-8")
        doc = Elements(page)
        self.assertEqual((status, doc.tags.count("img"), doc.tags.count("script"), doc.tags.count("style")), (1, 0, 0, 1))
        self.assertFalse([a for a in doc.attrs if a.startswith("on") or a in ("src", "href", "style")])
        self.assertGreaterEqual(" ".join(doc.text).count(HOSTILE), 5)  # integrity, data: URL, header, time, note: all shown as text
        self.assertIn("\\u202e\\u0000", page)
        self.assertNotIn("\u202e", page)

    def test_untrusted_text_cannot_leave_a_markdown_code_span(self):
        self.assertEqual(csc._md("a|b"), "`a\\u007cb`")
        self.assertEqual(csc._md("x`y``z"), "```x`y``z```")
        self.assertEqual(csc._md("`edge`"), "`` `edge` ``")
        self.assertEqual(csc._md(" pad "), "`  pad  `")
        self.assertEqual(csc._md("line\nbreak\r\x1b[0m"), "`line\\u000abreak\\u000d\\u001b[0m`")
        self.assertEqual(csc._md(""), "")
        note = "![x](http://e.example/p.png) [l](http://e.example) @octocat #1 <b> | `tick` \\| end"
        md = self.reports(allow=f"/app.js # {note}")[2]
        row = next(line for line in md.splitlines() if "octocat" in line)
        self.assertIn("``![x](http://e.example/p.png) [l](http://e.example) @octocat #1 <b> \\u007c `tick` \\\\u007c end``", row)
        # No pipe from the capture survives, so every row keeps the column count of its header.
        self.assertEqual(row.count("|"), 7)
        for line in md.splitlines():
            if line.startswith("|"):
                self.assertNotRegex(re.sub(r"`+ ?.*?`+", "", line), r"[<>\[\]@#]|https?:")

    def test_markdown_caps_rows_for_the_job_summary(self):
        tags = "".join(f'<script src="/s{i}.js"></script>' for i in range(csc.MARKDOWN_MAX_ROWS + 5))
        status, page, md = self.reports(current=har(tags, []))
        # 205 scripts, 205 missing_sri findings, and 205 missing bodies plus the missing allowlist.
        for what, extra in (("scripts", 5), ("findings", 5), ("checks that did not run", 6)):
            self.assertIn(f"Showing the first {csc.MARKDOWN_MAX_ROWS} of {csc.MARKDOWN_MAX_ROWS + extra} {what}. The HTML report lists all of them.", md)
        self.assertEqual(len([line for line in md.splitlines() if line.startswith("| `https://shop.example/s")]), csc.MARKDOWN_MAX_ROWS)
        self.assertLess(len(md.encode()), 1024 * 1024)
        self.assertEqual(page.count("<code>https://shop.example/s"), 3 * (csc.MARKDOWN_MAX_ROWS + 5))  # inventory, findings and unrun checks list all of them

    def test_report_options_follow_the_output_rules(self):
        clean = self.file("clean.har", har())
        self.assertEqual(self.run_cli(clean, "--html-report", "-", "--markdown-report", "-")[0], 2)
        self.assertEqual(self.run_cli(clean, "--json", "--html-report", "-")[0], 2)
        self.assertEqual(self.run_cli(clean, "--html-report", clean)[0], 2)
        self.assertEqual(self.run_cli(clean, "--html-report", str(self.dir / "same"), "--csv", str(self.dir / "same"))[0], 2)
        status, out, err = self.run_cli(clean, "--markdown-report", "-")
        self.assertTrue(out.startswith("## Payment page script and header evidence"))
        self.assertIn("NOT CHECKED allowlist_not_supplied", err)  # the text summary moves to standard error
        status, out, err = self.run_cli(clean, "--html-report", "-")
        self.assertTrue(out.startswith("<!doctype html>"))
        self.assertEqual(pathlib.Path(clean).read_text(encoding="utf-8"), har())

    def test_html_input_and_fixed_time(self):
        page_file = self.file("page.html", '<script src="/a.js"></script>')
        self.assertEqual(self.run_cli(page_file, "--html-report", str(self.dir / "h.html"), "--markdown-report", str(self.dir / "h.md"))[0], 1)
        page = (self.dir / "h.html").read_text(encoding="utf-8")
        self.assertIn("Not available (HTML input)", page)
        self.assertIn("Saved HTML (no response headers, no runtime scripts, no script bodies)", page)
        self.assertEqual(csc._now(), "2026-12-23T04:26:40Z")
        os.environ["SOURCE_DATE_EPOCH"] = "not a number"
        self.assertRegex(csc._now(), r"^20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ$")

    def test_version(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as stop:
            csc.main(["--version"])
        self.assertEqual((stop.exception.code, out.getvalue()), (0, "checkout-script-check 0.3.0\n"))

    def test_action_offers_the_report_inputs(self):
        action = (pathlib.Path(__file__).parent / "action.yml").read_text(encoding="utf-8")
        self.assertIn('if [ -n "$CSC_HTML_REPORT" ]; then args+=("--html-report=$CSC_HTML_REPORT"); fi', action)
        self.assertIn('if [ -n "$CSC_MARKDOWN_REPORT" ]; then args+=("--markdown-report=$CSC_MARKDOWN_REPORT"); fi', action)
        for name in ("html-report", "markdown-report"):
            self.assertRegex(action, rf'  {name}:\n    description: [^\n]+\n    default: ""\n')


# ---------- v0.3.0: who loaded each script (HAR _initiator) ----------

TM = "https://tags.example/tm.js"
PIXEL = "https://evil.example/pixel.js"
PAGE = f"{SHOP}/checkout"


def loaded(entry, initiator):
    return {**entry, "_initiator": initiator}


def by_parser(url=PAGE):
    return {"type": "parser", "url": url, "lineNumber": 3}


def by_script(*urls, parent=None):
    stack = {"callFrames": [{"functionName": "", "scriptId": "9", "url": u, "lineNumber": 1, "columnNumber": 2} for u in urls]}
    if parent:
        stack["parent"] = parent
    return {"type": "script", "stack": stack}


DEFAULT = object()


def chain_har(pixel_initiator=DEFAULT, tm_initiator=DEFAULT, extra=()):
    """The page tags app.js; an inline script adds the tag manager; the tag manager adds the pixel."""
    scripts = [
        loaded(script(f"{SHOP}/app.js", APP), by_parser()),
        loaded(script(TM, "tm"), by_script(PAGE) if tm_initiator is DEFAULT else tm_initiator),
        loaded(script(PIXEL, "px"), by_script(TM, parent={"description": "PendingScript", "callFrames": [{"url": PAGE}]}) if pixel_initiator is DEFAULT else pixel_initiator),
        *extra,
    ]
    return har(APP_TAG + "<script>boot()</script>", scripts)


def rows_by_url(report):
    return {r["url"]: r for r in report["inventory"]}


class V030Initiators(unittest.TestCase):
    def test_parser_first_party_and_third_party_paths(self):
        rows = rows_by_url(csc.analyze(chain_har()))
        self.assertEqual(rows[f"{SHOP}/app.js"], {
            "url": f"{SHOP}/app.js", "kind": "external_static", "authorized": "not_evaluated", "sri_attribute": sha384(APP), "observed_sha384": sha384(APP),
            "initiator_type": "parser", "initiator_url": PAGE, "initiator_chain": [PAGE], "injection_path": "parser"})
        self.assertEqual([rows[TM][k] for k in ("initiator_type", "initiator_url", "initiator_chain", "injection_path")], ["script", PAGE, [PAGE], "first_party_script"])
        self.assertEqual([rows[PIXEL][k] for k in ("initiator_type", "initiator_url", "initiator_chain", "injection_path")], ["script", TM, [TM, PAGE], "third_party_script"])
        self.assertNotIn("initiator_type", rows[f"{PAGE}#inline-script-1"])

    def test_unapproved_script_names_its_chain_and_the_finding_is_otherwise_unchanged(self):
        allow = f"/app.js\n{TM} # tag manager"
        report = csc.analyze(chain_har(), chain_har(), allow)
        plain = csc.analyze(har(APP_TAG + "<script>boot()</script>", [script(f"{SHOP}/app.js", APP), script(TM, "tm"), script(PIXEL, "px")]), None, allow)
        self.assertEqual(codes(report), ["unauthorized_dynamic_script"])
        finding = report["findings"][0]
        self.assertEqual((finding["target"], finding["detail"], finding["initiator_chain"], finding["injection_path"]), (PIXEL, "", [TM, PAGE], "third_party_script"))
        self.assertEqual({k: finding[k] for k in ("code", "requirement", "target", "detail", "message")}, plain["findings"][0])
        self.assertNotIn("initiator_chain", plain["findings"][0])
        notes = [(n["target"], n["detail"], n["incomplete"]) for n in report["notices"] if n["code"] == "third_party_injected_script"]
        self.assertEqual(notes, [(PIXEL, f"{TM} <- {PAGE}", False)])
        self.assertIn(f"       loaded by: {TM} <- {PAGE} (third_party_script)\n", csc.summary(report))
        self.assertNotIn("loaded by", csc.summary(plain))

    def test_capture_without_initiator_reports_exactly_as_before(self):
        plain = har(APP_TAG, [script(f"{SHOP}/app.js", APP), script(TM, "tm")])
        report = csc.analyze(plain, plain, "/app.js")
        self.assertNotIn("initiator", json.dumps(report))
        self.assertEqual(csc.inventory_csv(report).split("\r\n")[0], "url,kind,authorized,sri_attribute,observed_sha384,business_justification_placeholder")
        rows = list(csv.reader(io.StringIO(csc.audit_inventory_csv(csc.analyze(har(APP_TAG + "<script>x()</script>"))), newline="")))
        self.assertEqual(rows[0], list(csc.AUDIT_CSV_COLUMNS))
        self.assertEqual(rows[0][5:], ["initiator_type", "initiator_url", "initiator_chain", "injection_path", "justification"])
        self.assertEqual([r[5:9] for r in rows[1:]], [["not_recorded", "", "", "not_recorded"], ["not_applicable", "", "", "not_applicable"]])

    def test_async_stack_with_empty_top_frames_reads_the_parent(self):
        nested = {"type": "script", "stack": {"callFrames": [], "parent": {"description": "Promise.then", "callFrames": [{"url": ""}, {"url": TM}], "parent": {"callFrames": [{"url": PAGE}]}}}}
        row = rows_by_url(csc.analyze(chain_har(nested)))[PIXEL]
        self.assertEqual((row["initiator_url"], row["initiator_chain"]), (TM, [TM, PAGE]))
        deep = {"callFrames": [{"url": TM}]}
        for _ in range(40):  # Deeper than the tool reads: the source is then unknown, not a crash.
            deep = {"callFrames": [], "parent": deep}
        row = rows_by_url(csc.analyze(chain_har({"type": "script", "stack": deep})))[PIXEL]
        self.assertEqual((row["initiator_url"], row["initiator_chain"], row["injection_path"]), ("", [], "script_unknown_source"))

    def test_module_import_and_extension_initiators(self):
        row = rows_by_url(csc.analyze(chain_har({"type": "script", "url": f"{SHOP}/app.js#x", "lineNumber": 1})))[PIXEL]
        self.assertEqual((row["initiator_url"], row["initiator_chain"], row["injection_path"]), (f"{SHOP}/app.js", [f"{SHOP}/app.js", PAGE], "first_party_script"))
        row = rows_by_url(csc.analyze(chain_har(by_script("chrome-extension://abcdefgh/content.js"))))[PIXEL]
        self.assertEqual((row["initiator_chain"], row["injection_path"]), (["chrome-extension://abcdefgh/content.js"], "third_party_script"))

    def test_malformed_initiators_are_ignored_or_neutralized(self):
        for bad in (None, "parser", 7, [], {}, {"type": None}, {"type": 5, "url": PAGE}):
            with self.subTest(bad=bad):
                self.assertNotIn("initiator_type", rows_by_url(csc.analyze(chain_har(bad)))[PIXEL])
        for odd, want in (({"type": "PARSER", "url": PAGE}, ("parser", PAGE, "parser")), ({"type": "<img>", "url": PAGE}, ("other", PAGE, "other")),
                          ({"type": "preflight", "url": 5, "stack": "x"}, ("preflight", "", "other")), ({"type": "script", "stack": {"callFrames": [None, 3, {"url": None}, {}]}}, ("script", "", "script_unknown_source")),
                          ({"type": "script", "stack": {"callFrames": {"url": TM}, "parent": []}, "url": TM}, ("script", TM, "third_party_script"))):
            with self.subTest(odd=odd):
                row = rows_by_url(csc.analyze(chain_har(odd)))[PIXEL]
                self.assertEqual((row["initiator_type"], row["initiator_url"], row["injection_path"]), want)

    def test_loops_and_long_chains_end(self):
        row = rows_by_url(csc.analyze(chain_har(by_script(TM), by_script(PIXEL))))[PIXEL]
        self.assertEqual((row["initiator_chain"], row["injection_path"]), ([TM], "third_party_script"))
        self.assertEqual(rows_by_url(csc.analyze(chain_har(by_script(PIXEL))))[PIXEL]["initiator_chain"], [])
        hops = [loaded(script(f"https://t{i}.example/h.js", str(i)), by_script(f"https://t{i - 1}.example/h.js" if i else PAGE)) for i in range(30)]
        chain = rows_by_url(csc.analyze(har(APP_TAG, hops)))["https://t29.example/h.js"]["initiator_chain"]
        self.assertEqual((len(chain), chain[0]), (csc.MAX_CHAIN, "https://t28.example/h.js"))

    def test_first_loaded_request_speaks_for_a_url_and_frames_get_their_own_document(self):
        again = loaded(script(PIXEL, "px"), by_script(f"{SHOP}/app.js"))
        failed = loaded(script("https://late.example/x.js", "", status=404), by_script(TM))
        frame = {"_resourceType": "document", "_initiator": by_parser(), "request": {"method": "GET", "url": "https://psp.example/fields", "headers": [{"name": "Sec-Fetch-Dest", "value": "iframe"}]},
                 "response": {"status": 200, "headers": [], "content": {"mimeType": "text/html", "text": "<p>"}}}
        inside = loaded({**script("https://psp.example/hosted.js", "h"), "request": {"method": "GET", "url": "https://psp.example/hosted.js", "headers": [{"name": "Referer", "value": "https://psp.example/fields"}]}}, by_parser("https://psp.example/fields"))
        report = csc.analyze(chain_har(extra=[again, failed, frame, inside]))
        rows = rows_by_url(report)
        self.assertEqual(rows[PIXEL]["initiator_url"], TM)
        self.assertNotIn("https://late.example/x.js", rows)
        self.assertEqual((rows["https://psp.example/fields"]["injection_path"], rows["https://psp.example/hosted.js"]["initiator_chain"], rows["https://psp.example/hosted.js"]["injection_path"]),
                         ("parser", ["https://psp.example/fields"], "parser"))
        self.assertEqual([n["target"] for n in report["notices"] if n["code"] == "third_party_injected_script"], [PIXEL])

    def test_the_same_script_in_two_frames_names_each_frame(self):
        def frame(url):
            return {"_resourceType": "document", "_initiator": by_parser(), "request": {"method": "GET", "url": url, "headers": [{"name": "Sec-Fetch-Dest", "value": "iframe"}]},
                    "response": {"status": 200, "headers": [], "content": {"mimeType": "text/html", "text": "<p>"}}}

        def hosted(frame_url, initiator):
            entry = {**script("https://psp.example/hosted.js", "h"), "request": {"method": "GET", "url": "https://psp.example/hosted.js", "headers": [{"name": "Referer", "value": frame_url}]}}
            return loaded(entry, initiator) if initiator else entry

        card, cvc, pin = "https://psp.example/card", "https://psp.example/cvc", "https://psp.example/pin"
        extra = [frame(card), frame(cvc), frame(pin), hosted(card, by_parser(card)), hosted(cvc, by_parser(cvc)), hosted(pin, None), hosted(card, by_script(TM))]
        rows = [r for r in csc.analyze(chain_har(extra=extra))["inventory"] if r["url"].endswith("/hosted.js")]
        self.assertEqual([r.get("initiator_chain") for r in rows], [[card], [cvc], None])  # No _initiator on the third request: nothing is borrowed from the others.

    def test_audit_csv_has_the_chain_and_the_justification(self):
        hostile = by_script("https://tags.example/=cmd.js")
        report = csc.analyze(chain_har(hostile, extra=[loaded(script("https://tags.example/=cmd.js", "c"), {"type": "=1+1", "url": '=HYPERLINK("x")'})]), None, f"/app.js # checkout bundle\n{TM}")
        rows = {r[0]: r for r in csv.reader(io.StringIO(csc.audit_inventory_csv(report), newline=""))}
        self.assertEqual(rows[f"{SHOP}/app.js"][5:], ["parser", PAGE, PAGE, "parser", "checkout bundle"])
        self.assertEqual(rows[TM][5:], ["script", PAGE, PAGE, "first_party_script", csc.JUSTIFICATION_PLACEHOLDER])
        self.assertEqual(rows[PIXEL][5:9], ["script", "https://tags.example/=cmd.js", "https://tags.example/=cmd.js <- =HYPERLINK(\"x\")", "third_party_script"])
        self.assertEqual(rows["https://tags.example/=cmd.js"][5:8], ["other", "'=HYPERLINK(\"x\")", "'=HYPERLINK(\"x\")"])  # Not a URL: kept as written, and shown as text by spreadsheets.
        self.assertEqual(csc.inventory_csv(report).count("\r\n"), len(report["inventory"]) + 1)

    def test_sarif_keeps_its_fingerprint_and_adds_the_chain(self):
        allow = f"/app.js\n{TM}"
        with_chain = csc.sarif(csc.analyze(chain_har(), None, allow), "c.har")["runs"][0]["results"][0]
        plain = csc.sarif(csc.analyze(har(APP_TAG + "<script>boot()</script>", [script(f"{SHOP}/app.js", APP), script(TM, "tm"), script(PIXEL, "px")]), None, allow), "c.har")["runs"][0]["results"][0]
        self.assertEqual(with_chain["partialFingerprints"], plain["partialFingerprints"])
        self.assertEqual(with_chain["properties"], {"initiatorType": "script", "initiatorUrl": TM, "initiatorChain": [TM, PAGE], "injectionPath": "third_party_script"})
        self.assertEqual(with_chain["message"]["text"], plain["message"]["text"] + f" (loaded by: {TM} <- {PAGE})")
        self.assertNotIn("properties", plain)

    def test_reports_show_who_loaded_each_script(self):
        def reports(capture):
            report, details = csc._analyze(capture, None, f"/app.js\n{TM}", "")
            pack = csc.evidence(report, details, [], False, "2026-12-23T00:00:00Z")
            return csc.html_report(pack), csc.markdown_report(pack)

        page, md = reports(chain_har(by_script("https://tags.example/<img src=x onerror=alert(1)>.js")))
        self.assertIn("Recorded for 3 of 3 script and frame requests (_initiator in the HAR).", page)
        self.assertIn('<span class="warn">Script from another origin in the chain</span> <code>https://tags.example/%3Cimg%20src=x%20onerror=alert(1)%3E.js</code>', page)
        self.assertIn(f'<span class="muted">Script from the page&#x27;s own origin</span> <code>{PAGE}</code>', page)
        self.assertIn('<span class="muted label">not applicable</span>', page)
        self.assertNotIn("<img", page)
        self.assertIn("| Loaded by (nearest first) |", md)
        self.assertIn(f"HTML parser (a tag in a document): `{PAGE}` |", md)
        page, md = reports(har(APP_TAG, [script(f"{SHOP}/app.js", APP), script(TM, "tm")]))
        self.assertIn("Not recorded: none of the 2 script and frame requests carries _initiator, so what loaded them is not shown.", page)
        self.assertIn('<span class="muted label">not recorded</span>', page)
        self.assertNotIn("| Loaded by (nearest first) |", md)
        self.assertIn("| Who loaded each script | Not recorded: none of the 2", md)

    def test_cli_writes_the_audit_csv(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture = pathlib.Path(tmp, "c.har")
            capture.write_text(chain_har(), encoding="utf-8")
            allow = pathlib.Path(tmp, "allow.txt")
            allow.write_text(f"/app.js\n{TM} # tag manager, CHG-7\n", encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = csc.main([str(capture), "--allowlist", str(allow), "--csv-inventory", str(pathlib.Path(tmp, "audit.csv")), "--csv", str(pathlib.Path(tmp, "plain.csv"))])
                both = csc.main([str(capture), "--csv-inventory", "-", "--csv", "-"])
            self.assertEqual((status, both), (1, 2))
            self.assertIn("loaded by: https://tags.example/tm.js <- https://shop.example/checkout (third_party_script)", out.getvalue())
            rows = list(csv.reader(pathlib.Path(tmp, "audit.csv").open(newline="", encoding="utf-8")))
            self.assertEqual(rows[2][5:], ["script", PAGE, PAGE, "first_party_script", "tag manager, CHG-7"])
            self.assertEqual(pathlib.Path(tmp, "plain.csv").read_bytes().decode("utf-8").split("\r\n")[0], ",".join(csc.CSV_COLUMNS))


if __name__ == "__main__":
    unittest.main()
