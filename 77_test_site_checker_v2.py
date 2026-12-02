# 77_test_site_checker_v2.py
# ============================================================================
# UNIT TESTS for 76_site_checker_v2.py   (SESSION 3 - testing with unittest)
# ----------------------------------------------------------------------------
# A unit test is a small program that checks one behaviour and fails loudly if
# the code ever stops doing it. Tests let you change code (refactor!) with
# confidence: if everything still passes, you did not break anything.
#
# HOW IT WORKS
#   - Each class below inherits from unittest.TestCase (INHERITANCE again).
#   - Every method whose name starts with "test" is one test.
#   - setUp() runs before EACH test; setUpClass() once before a class's tests.
#   - self.assertEqual / assertTrue / assertRaises ... decide pass or fail.
#   - The tests start tiny web servers on YOUR OWN computer (127.0.0.1), so
#     nothing is sent to the internet and no real website is scanned.
#
# RUN (from the folder that contains 76_site_checker_v2.py):
#   python 77_test_site_checker_v2.py            (or:  python -m unittest -v 77_test_site_checker_v2)
#
# The HTTPS tests need  pip install cryptography  (only to make test certificates);
# without it those tests are skipped and everything else still runs.
# ============================================================================

import contextlib
import importlib.util
import io
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("sc2", os.path.join(HERE, "76_site_checker_v2.py"))
sc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sc)

try:                                              # only needed to make test certificates
    import datetime as _dt
    import ipaddress
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False


# ---------------------------------------------------------------------------
# Test helpers
# ---------------------------------------------------------------------------
def make_server(routes, cert=None, options=None):
    """Start a local web server. routes: path -> (status, [(header, value)], body bytes)."""
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _answer(self, table):
            status, headers, body = table.get(self.path, (404, [], b"not found"))
            self.send_response_only(status)             # no automatic Server/Date headers
            for key, value in headers:
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self._answer(routes)

        def do_OPTIONS(self):
            self._answer(options or {})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    if cert:
        import ssl
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(*cert)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    original_shutdown = server.shutdown

    def stop():                                   # also release the port when a test is finished
        original_shutdown()
        server.server_close()
    server.shutdown = stop
    return server, server.server_address[1]


def make_cert(prefix, dns=("localhost",), days_from=-1, days_to=90):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns[0])])
    now = _dt.datetime.now(_dt.timezone.utc)
    san = [x509.DNSName(d) for d in dns] + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now + _dt.timedelta(days=days_from - 1 if days_from < 0 else days_from))
            .not_valid_after(now + _dt.timedelta(days=days_to))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=True, key_cert_sign=True,
                                         content_commitment=False, data_encipherment=False,
                                         key_agreement=False, crl_sign=False, encipher_only=False,
                                         decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName(san), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = prefix + ".crt", prefix + ".key"
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                  serialization.NoEncryption()))
    return cert_path, key_path


def titles(result):
    return [s.title for s in result.suggestions]


def get(result, title):
    return next((s for s in result.suggestions if s.title == title), None)


WEAK_SITE = {
    "/": (200, [("Server", "Apache/2.4.49 (Unix)"), ("X-Powered-By", "PHP/7.4.3"),
                ("Set-Cookie", "sessionid=SECRETVALUE123; Path=/"), ("Set-Cookie", "theme=dark; Path=/"),
                ("Content-Type", "text/html")],
          b"<html><head><title>Mwangi &amp; Sons</title>"
          b"<meta name='generator' content='WordPress 5.0'></head><body>wp-content</body></html>"),
    "/robots.txt": (200, [], b"User-agent: *\nDisallow: /admin/\nDisallow: /backup/\nDisallow: /images/\n"),
}


# ===========================================================================
# SESSION 1 tests - Enums, inheritance, abstract classes, registry
# ===========================================================================
class TestEnums(unittest.TestCase):
    def test_severity_orders_naturally(self):
        self.assertTrue(sc.Severity.HIGH > sc.Severity.LOW)
        self.assertTrue(sc.Severity.INFO < sc.Severity.CRITICAL)
        self.assertTrue(sc.Severity.MEDIUM >= sc.Severity.MEDIUM)      # from total_ordering
        self.assertEqual(max(sc.Severity), sc.Severity.CRITICAL)

    def test_severity_prints_nicely_and_has_weight(self):
        self.assertEqual(str(sc.Severity.HIGH), "High")
        self.assertEqual(sc.Severity.CRITICAL.weight, 10)
        self.assertEqual(sc.Severity.INFO.weight, 0)

    def test_from_text_is_forgiving_and_strict(self):
        self.assertIs(sc.Severity.from_text(" high "), sc.Severity.HIGH)
        with self.assertRaises(ValueError):
            sc.Severity.from_text("urgent")

    def test_comparing_with_another_type_is_not_allowed(self):
        with self.assertRaises(TypeError):
            sc.Severity.HIGH < 3

    def test_confidence(self):
        self.assertEqual(str(sc.Confidence.OBSERVED), "Observed")
        self.assertIs(sc.Confidence.from_text("suspected"), sc.Confidence.SUSPECTED)
        with self.assertRaises(ValueError):
            sc.Confidence.from_text("sure")


class TestBaseCheckAndRegistry(unittest.TestCase):
    def test_base_check_cannot_be_created(self):
        with self.assertRaises(TypeError):
            sc.BaseCheck()

    def test_child_without_run_cannot_be_created(self):
        class Lazy(sc.BaseCheck):
            name = "lazy"
        with self.assertRaises(TypeError):
            Lazy()

    def test_all_builtin_checks_are_registered_and_are_children(self):
        expected = {"dns", "page", "https_redirect", "headers", "cookies", "disclosure", "tls",
                    "well_known", "http_methods", "email_security", "exposed_files", "subdomains", "ports"}
        self.assertTrue(expected <= set(sc.BaseCheck.registry))
        for cls in sc.BaseCheck.registry.values():
            self.assertTrue(issubclass(cls, sc.BaseCheck))

    def test_default_and_optional_checks(self):
        defaults = [c.name for c in sc.SiteChecker.build_checks()]
        self.assertEqual(defaults, list(sc.SiteChecker.DEFAULT_CHECKS))
        withports = [c.name for c in sc.SiteChecker.build_checks({"ports", "exposed_files"})]
        self.assertEqual(withports[-2:], ["ports", "exposed_files"])
        for name in sc.SiteChecker.OPTIONAL_CHECKS:
            self.assertTrue(sc.BaseCheck.registry[name].optional)

    def test_a_custom_check_can_be_plugged_in_without_editing_sitechecker(self):
        @sc.register_check
        class AlwaysFinds(sc.BaseCheck):
            name, title = "always", "Always finds something"

            def run(self, ctx, result):
                result.add(sc.SuggestedFinding("demo", "Demo finding", "Low", "d", "r"))
        try:
            self.assertIn("always", sc.BaseCheck.registry)
            checker = sc.SiteChecker("http://localhost:1/", authorised=True, checks=[AlwaysFinds()])
            result = checker.run()
            self.assertEqual(titles(result), ["Demo finding"])
        finally:
            del sc.BaseCheck.registry["always"]

    def test_execute_turns_expected_errors_into_notes(self):
        class Broken(sc.BaseCheck):
            name, title = "broken", "Broken check"

            def run(self, ctx, result):
                raise ValueError("boom")
        result = sc.SiteScanResult("x")
        Broken().execute(None, result)
        self.assertEqual(result.notes, ["Broken check could not be completed: boom"])

    def test_stopscan_is_not_swallowed(self):
        class Stopper(sc.BaseCheck):
            name, title = "stopper", "Stopper"

            def run(self, ctx, result):
                raise sc.StopScan("halt")
        with self.assertRaises(sc.StopScan):
            Stopper().execute(None, sc.SiteScanResult("x"))

    def test_only_checks_are_accepted_in_the_list(self):
        with self.assertRaises(TypeError):
            sc.SiteChecker("http://localhost:1/", authorised=True, checks=["headers"])

    def test_exception_family(self):
        self.assertTrue(issubclass(sc.ScanNotAuthorised, sc.ScanError))
        self.assertTrue(issubclass(sc.InvalidTarget, ValueError))      # multiple inheritance
        self.assertTrue(issubclass(sc.InvalidTarget, sc.ScanError))

    def test_repr_of_a_check(self):
        self.assertEqual(repr(sc.HeadersCheck()), "<HeadersCheck name='headers'>")


# ===========================================================================
# SESSION 2 tests - dunder methods, dataclass, reporters
# ===========================================================================
class TestSuggestedFinding(unittest.TestCase):
    def make(self, title="T", severity="High", check="headers", **kw):
        return sc.SuggestedFinding(check, title, severity, "d", "r", **kw)

    def test_accepts_text_or_enum_and_stores_enum(self):
        self.assertIs(self.make(severity="medium").severity, sc.Severity.MEDIUM)
        self.assertIs(self.make(severity=sc.Severity.LOW).severity, sc.Severity.LOW)

    def test_rejects_bad_values(self):
        with self.assertRaises(ValueError):
            self.make(severity="Urgent")
        with self.assertRaises(ValueError):
            self.make(confidence="Sure")

    def test_str_and_repr(self):
        f = self.make(title="Missing HSTS", severity="Medium")
        self.assertEqual(str(f), "[Medium] Missing HSTS (Observed)")
        self.assertIn("Missing HSTS", repr(f))
        self.assertTrue(repr(f).startswith("SuggestedFinding("))

    def test_equality_means_same_finding_not_same_severity(self):
        a, b = self.make("X", "High"), self.make("X", "Low")
        self.assertEqual(a, b)
        self.assertNotEqual(a, self.make("Y", "High"))
        self.assertNotEqual(a, self.make("X", "High", check="cookies"))
        self.assertNotEqual(a, "X")

    def test_hash_lets_findings_live_in_sets(self):
        self.assertEqual(len({self.make("X", "High"), self.make("X", "Low"), self.make("Y")}), 2)

    def test_sorting_most_severe_first(self):
        items = [self.make("a", "Low"), self.make("b", "Critical"), self.make("c", "Info"), self.make("d", "High")]
        self.assertEqual([f.title for f in sorted(items, reverse=True)], ["b", "d", "a", "c"])
        self.assertTrue(self.make("a", "Low") < self.make("b", "High"))

    def test_full_description_is_tagged(self):
        text = self.make(evidence="Server: x", confidence="Suspected").full_description()
        self.assertTrue(text.startswith("[Automated scan - Suspected] d"))
        self.assertTrue(text.endswith("Evidence: Server: x"))
        self.assertNotIn("Evidence", self.make().full_description())

    def test_dict_round_trip(self):
        f = self.make("T", "Medium", evidence="e", confidence="Suspected")
        again = sc.SuggestedFinding.from_dict(json.loads(json.dumps(f.to_dict())))
        self.assertEqual((again.title, again.severity, again.confidence, again.evidence),
                         ("T", sc.Severity.MEDIUM, sc.Confidence.SUSPECTED, "e"))


class TestSiteScanResult(unittest.TestCase):
    def setUp(self):
        self.result = sc.SiteScanResult("https://x.example/")
        for title, sev in (("low one", "Low"), ("crit", "Critical"), ("info", "Info"), ("high", "High")):
            self.result.add(sc.SuggestedFinding("c", title, sev, "d", "r"))

    def test_behaves_like_a_collection(self):
        self.assertEqual(len(self.result), 4)
        self.assertEqual([s.title for s in self.result], ["crit", "high", "low one", "info"])
        self.assertIn("crit", self.result)
        self.assertNotIn("missing", self.result)
        self.assertIn(sc.SuggestedFinding("c", "high", "Low", "x", "y"), self.result)

    def test_counts_and_risk(self):
        counts = self.result.counts()
        self.assertEqual(counts[sc.Severity.CRITICAL], 1)
        self.assertEqual(list(counts)[0], sc.Severity.CRITICAL)        # most severe first
        self.assertEqual(self.result.risk_points, 10 + 7 + 1 + 0)

    def test_str_and_duration(self):
        self.assertIn("4 suggestion(s)", str(self.result))
        self.assertIsNone(self.result.duration)
        self.result.finished = self.result.started
        self.assertEqual(self.result.duration, 0)

    def test_dict_round_trip_keeps_everything(self):
        self.result.info["status"] = 200
        self.result.info["open_ports"] = ("a", "b")
        self.result.note("hello")
        self.result.finished = datetime.now(timezone.utc)
        again = sc.SiteScanResult.from_dict(json.loads(json.dumps(self.result.to_dict())))
        self.assertEqual(again.url, self.result.url)
        self.assertEqual(titles(again), titles(self.result))
        self.assertEqual(again.notes, ["hello"])
        self.assertEqual(again.info["open_ports"], ["a", "b"])        # tuples become lists in JSON
        self.assertEqual(again.started, self.result.started)

    def test_class_attribute_is_shared(self):
        self.assertEqual(sc.SiteScanResult.SCHEMA_VERSION, 2)
        self.assertEqual(self.result.to_dict()["schema_version"], 2)


class TestHeaderRule(unittest.TestCase):
    def test_rules_table(self):
        self.assertEqual(len(sc.HeadersCheck.RULES), 6)
        self.assertTrue(all(isinstance(r, sc.HeaderRule) for r in sc.HeadersCheck.RULES))

    def test_dataclass_is_frozen_and_comparable(self):
        rule = sc.HeadersCheck.RULES[0]
        with self.assertRaises(Exception):
            rule.title = "changed"
        self.assertEqual(rule, sc.HeadersCheck.RULES[0])

    def test_frame_ancestors_in_csp_satisfies_clickjacking_rule(self):
        site = {"/": (200, [("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")], b"x")}
        server, port = make_server(site)
        try:
            result = sc.SiteChecker(f"http://localhost:{port}/", authorised=True,
                                    checks=[sc.DnsCheck(), sc.MainPageCheck(), sc.HeadersCheck()]).run()
        finally:
            server.shutdown()
        self.assertNotIn("No clickjacking protection", result)
        self.assertNotIn("Missing Content-Security-Policy", result)
        self.assertIn("Missing Referrer-Policy", result)


class TestReporters(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        server, port = make_server(dict(WEAK_SITE, **{"/": (200, [("Server", "<script>alert(1)</script>/1.0")],
                                                            b"<title><b>x</b></title>")}))
        cls.result = sc.SiteChecker(f"http://localhost:{port}/", authorised=True).run()
        server.shutdown()

    def test_registry_and_factory(self):
        self.assertEqual(set(sc.Reporter.registry), {"text", "json", "html"})
        self.assertIsInstance(sc.Reporter.create("HTML"), sc.HtmlReporter)
        with self.assertRaises(ValueError):
            sc.Reporter.create("pdf")

    def test_base_reporter_cannot_be_created(self):
        with self.assertRaises(TypeError):
            sc.Reporter()

    def test_for_path_picks_by_extension(self):
        self.assertIsInstance(sc.Reporter.for_path("a/report.HTML"), sc.HtmlReporter)
        self.assertIsInstance(sc.Reporter.for_path("r.json"), sc.JsonReporter)
        self.assertIsInstance(sc.Reporter.for_path("r.unknown"), sc.TextReporter)

    def test_every_reporter_renders_a_string_with_the_target(self):
        for name in sc.Reporter.registry:               # POLYMORPHISM: same call, different result
            text = sc.Reporter.create(name).render(self.result)
            self.assertIsInstance(text, str)
            self.assertIn("localhost", text)

    def test_text_report_content(self):
        text = sc.TextReporter().render(self.result)
        self.assertIn("WEBSITE CHECK REPORT", text)
        self.assertIn("Missing Content-Security-Policy", text)
        self.assertIn("NOTES AND LIMITS", text)

    def test_json_report_is_valid_and_complete(self):
        data = json.loads(sc.JsonReporter().render(self.result))
        self.assertEqual(len(data["suggestions"]), len(self.result))
        self.assertEqual(data["schema_version"], 2)

    def test_html_report_escapes_hostile_content(self):
        page = sc.HtmlReporter().render(self.result)
        self.assertNotIn("<script>", page)                  # the site tried to inject script
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertIn("<!doctype html>", page)

    def test_save_writes_the_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = sc.Reporter.create("json").save(self.result, os.path.join(folder, "r.json"))
            with open(path, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["url"], self.result.url)


# ===========================================================================
# SESSION 3 tests - session / context manager, history, diff
# ===========================================================================
class TestHttpSession(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.port = make_server({"/": (200, [], b"ok"), "/a": (301, [("Location", "/b")], b""),
                                            "/b": (200, [], b"b")})

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_context_manager_opens_and_closes(self):
        session = sc.HttpSession()
        self.assertFalse(session.is_open)
        with session as inside:
            self.assertIs(inside, session)
            self.assertTrue(session.is_open)
        self.assertFalse(session.is_open)

    def test_exit_runs_even_after_an_error_and_does_not_hide_it(self):
        session = sc.HttpSession()
        with self.assertRaises(RuntimeError):
            with session:
                raise RuntimeError("inside the block")
        self.assertFalse(session.is_open)

    def test_fetch_outside_with_block_is_refused(self):
        with self.assertRaises(sc.ScanError):
            sc.HttpSession().fetch(f"http://localhost:{self.port}/")

    def test_fetch_follows_same_host_redirects_and_counts_requests(self):
        with sc.HttpSession(stay_on_host="localhost") as session:
            reply = session.fetch(f"http://localhost:{self.port}/a")
            self.assertEqual((reply.status, reply.text, len(reply.chain)), (200, "b", 1))
            self.assertTrue(reply.ok)
            self.assertEqual(session.request_count, 2)

    def test_delay_between_requests_is_enforced(self):
        with sc.HttpSession(delay=0.4) as session:
            start = time.monotonic()
            session.fetch(f"http://localhost:{self.port}/")
            session.fetch(f"http://localhost:{self.port}/")
            self.assertGreaterEqual(time.monotonic() - start, 0.4)

    def test_retry_after_a_timeout(self):
        calls = []

        class Slow(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                calls.append(1)
                if len(calls) == 1:
                    time.sleep(1.0)                           # first attempt is too slow
                self.send_response_only(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                try:
                    self.wfile.write(b"ok")
                except OSError:
                    pass
        server = ThreadingHTTPServer(("127.0.0.1", 0), Slow)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with sc.HttpSession(timeout=0.4, retries=1) as session:
                reply = session.fetch(f"http://localhost:{server.server_address[1]}/")
            self.assertEqual(reply.text, "ok")
            self.assertEqual(session.request_count, 2)
        finally:
            server.shutdown()


class TestHistoryAndDiff(unittest.TestCase):
    def make_result(self, *items, url="https://x.example/"):
        result = sc.SiteScanResult(url)
        for title, severity in items:
            result.add(sc.SuggestedFinding("c", title, severity, "d", "r"))
        return result

    def test_diff_finds_new_fixed_changed_unchanged(self):
        old = self.make_result(("A", "High"), ("B", "Low"), ("C", "Medium"))
        new = self.make_result(("B", "Low"), ("C", "High"), ("D", "Info"))
        diff = sc.ScanDiff(old, new)
        self.assertEqual([s.title for s in diff.new_findings], ["D"])
        self.assertEqual([s.title for s in diff.fixed_findings], ["A"])
        self.assertEqual([s.title for s in diff.unchanged], ["B"])
        self.assertEqual([(a.title, str(a.severity), str(b.severity)) for a, b in diff.changed],
                         [("C", "Medium", "High")])
        self.assertTrue(diff.has_changes)
        text = str(diff)
        self.assertIn("NEW", text)
        self.assertIn("FIXED", text)
        self.assertIn("C: Medium -> High", text)

    def test_identical_scans_have_no_changes(self):
        a = self.make_result(("A", "High"))
        self.assertFalse(sc.ScanDiff(a, self.make_result(("A", "High"))).has_changes)

    def test_history_saves_loads_and_finds_previous(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "h.json")
            history = sc.ScanHistory(path)
            self.assertEqual(len(history), 0)
            self.assertIsNone(history.previous("https://x.example/"))
            history.add(self.make_result(("A", "High")))
            history.add(self.make_result(("A", "High"), ("B", "Low")))
            history.add(self.make_result(("Z", "Low"), url="https://other.example/"))
            self.assertFalse(os.path.exists(path + ".tmp"))     # safe-save leaves no temp file
            again = sc.ScanHistory(path)                        # a NEW object reads the file
            self.assertEqual(len(again), 3)
            self.assertEqual(titles(again.previous("https://x.example/")), ["A", "B"])
            self.assertEqual(len(again.scans_for("https://other.example/")), 1)
            self.assertEqual([r.url for r in again][0], "https://x.example/")

    def test_corrupt_history_file_is_reported_cleanly(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "h.json")
            with open(path, "w") as f:
                f.write("not json")
            with self.assertRaises(sc.ScanError):
                sc.ScanHistory(path)


# ===========================================================================
# DNS and e-mail security tests (a tiny fake DNS server runs on this computer)
# ===========================================================================
def dns_reply(query, txt_records, rcode=0, truncated=False, wrong_id=False):
    """Build a DNS reply by hand: header, the question, then TXT answers using a
    compression pointer (0xC00C) back to the name in the question."""
    qid = struct.unpack(">H", query[:2])[0]
    flags = 0x8180 | rcode | (0x0200 if truncated else 0)
    answers = b""
    for text in txt_records:
        raw = text.encode()
        chunks = b"".join(bytes([len(raw[i:i + 200])]) + raw[i:i + 200] for i in range(0, len(raw), 200))
        answers += b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 60, len(chunks)) + chunks
    header = struct.pack(">HHHHHH", (qid + 1) % 65536 if wrong_id else qid, flags, 1, len(txt_records), 0, 0)
    return header + query[12:] + answers


def parse_qname(packet):
    labels, pos = [], 12
    while packet[pos]:
        labels.append(packet[pos + 1:pos + 1 + packet[pos]].decode())
        pos += 1 + packet[pos]
    return ".".join(labels)


class FakeDns:
    def __init__(self, zone, silent=False):
        self.zone, self.silent = zone, silent
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.queries = []
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                data, addr = self.sock.recvfrom(512)
            except OSError:
                return
            name = parse_qname(data)
            self.queries.append(name)
            if self.silent:
                continue
            if name in self.zone:
                self.sock.sendto(dns_reply(data, self.zone[name]), addr)
            else:
                self.sock.sendto(dns_reply(data, [], rcode=3), addr)      # NXDOMAIN

    def close(self):
        self.sock.close()


class TestDnsResolver(unittest.TestCase):
    def test_build_query_layout(self):
        packet = sc.DnsResolver.build_query("_dmarc.example.com", 4660)
        self.assertEqual(struct.unpack(">HHHHHH", packet[:12]), (4660, 0x0100, 1, 0, 0, 0))
        self.assertEqual(parse_qname(packet), "_dmarc.example.com")
        self.assertEqual(packet[-4:], struct.pack(">HH", 16, 1))

    def test_parse_handles_compression_and_long_records(self):
        query = sc.DnsResolver.build_query("example.com", 7)
        long_text = "v=spf1 " + "ip4:10.0.0.1 " * 30 + "-all"            # longer than one 255-byte chunk
        reply = dns_reply(query, ["hello", long_text])
        self.assertEqual(sc.DnsResolver.parse_txt_answers(reply, 7), ["hello", long_text])

    def test_nxdomain_means_no_records(self):
        query = sc.DnsResolver.build_query("example.com", 7)
        self.assertEqual(sc.DnsResolver.parse_txt_answers(dns_reply(query, [], rcode=3), 7), [])

    def test_bad_replies_raise_dnserror(self):
        query = sc.DnsResolver.build_query("example.com", 7)
        for reply in (dns_reply(query, ["x"], wrong_id=True), dns_reply(query, [], truncated=True),
                      dns_reply(query, [], rcode=2), b"short"):
            with self.assertRaises(sc.DnsError):
                sc.DnsResolver.parse_txt_answers(reply, 7)

    def test_query_against_fake_server(self):
        fake = FakeDns({"example.test": ["v=spf1 -all"]})
        try:
            resolver = sc.DnsResolver("127.0.0.1", port=fake.port, timeout=2)
            self.assertEqual(resolver.query_txt("example.test"), ["v=spf1 -all"])
            self.assertEqual(resolver.query_txt("missing.test"), [])
        finally:
            fake.close()

    def test_silent_server_times_out_cleanly(self):
        fake = FakeDns({}, silent=True)
        try:
            with self.assertRaises(sc.DnsError):
                sc.DnsResolver("127.0.0.1", port=fake.port, timeout=0.5).query_txt("example.test")
        finally:
            fake.close()


class TestEmailSecurityCheck(unittest.TestCase):
    def run_check(self, zone, host="www.example.test", silent=False):
        fake = FakeDns(zone, silent=silent)
        try:
            ctx = sc.ScanContext(f"https://{host}", session=None, timeout=0.5,
                                 resolver=sc.DnsResolver("127.0.0.1", port=fake.port, timeout=0.5))
            result = sc.SiteScanResult(ctx.url)
            sc.EmailSecurityCheck().execute(ctx, result)
            return result, fake
        finally:
            fake.close()

    def test_missing_records(self):
        result, fake = self.run_check({})
        self.assertEqual(sorted(titles(result)), ["No DMARC record", "No SPF record"])
        self.assertIn("example.test", fake.queries)              # www. was stripped
        self.assertIn("_dmarc.example.test", fake.queries)

    def test_dangerous_policies(self):
        result, _ = self.run_check({"example.test": ["v=spf1 include:_spf.x.test +all"],
                                    "_dmarc.example.test": ["v=DMARC1; p=none; rua=mailto:a@example.test"]})
        self.assertEqual(get(result, "SPF allows any sender").severity, sc.Severity.HIGH)
        self.assertEqual(get(result, "DMARC policy is monitor-only (p=none)").severity, sc.Severity.LOW)

    def test_bare_all_is_also_dangerous(self):
        result, _ = self.run_check({"example.test": ["v=spf1 mx all"],
                                    "_dmarc.example.test": ["v=DMARC1; p=reject"]})
        self.assertIn("SPF allows any sender", result)

    def test_soft_fail_and_neutral(self):
        soft, _ = self.run_check({"example.test": ["v=spf1 mx ~all"], "_dmarc.example.test": ["v=DMARC1; p=reject"]})
        self.assertEqual(titles(soft), ["SPF uses soft fail (~all)"])
        neutral, _ = self.run_check({"example.test": ["v=spf1 mx ?all"], "_dmarc.example.test": ["v=DMARC1; p=reject"]})
        self.assertEqual(titles(neutral), ["SPF is neutral (?all)"])

    def test_good_configuration_has_no_findings(self):
        result, _ = self.run_check({"example.test": ["v=spf1 mx -all", "google-site-verification=abc"],
                                    "_dmarc.example.test": ["v=DMARC1; p=reject"]})
        self.assertEqual(titles(result), [])
        self.assertEqual(result.info["spf_record"], "v=spf1 mx -all")

    def test_multiple_spf_records(self):
        result, _ = self.run_check({"example.test": ["v=spf1 -all", "v=spf1 mx -all"],
                                    "_dmarc.example.test": ["v=DMARC1; p=reject"]})
        self.assertEqual(titles(result), ["Multiple SPF records"])

    def test_skipped_for_ip_addresses_and_single_labels(self):
        for host in ("127.0.0.1", "localhost"):
            ctx = sc.ScanContext(f"http://{host}/", session=None)
            result = sc.SiteScanResult(ctx.url)
            sc.EmailSecurityCheck().execute(ctx, result)
            self.assertEqual(titles(result), [])
            self.assertIn("not a domain name", result.notes[0])

    def test_dns_failure_becomes_a_note(self):
        result, _ = self.run_check({}, silent=True)
        self.assertEqual(titles(result), [])
        self.assertIn("could not be completed", result.notes[0])


# ===========================================================================
# Behaviour of the whole SiteChecker against local servers
# ===========================================================================
class TestSiteCheckerWeakSite(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.port = make_server(WEAK_SITE, options={
            "/": (204, [("Allow", "GET, HEAD, OPTIONS, TRACE, PUT")], b"")})
        cls.result = sc.SiteChecker(f"http://localhost:{cls.port}/", authorised=True).run()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_expected_suggestions(self):
        for title in ("Website served over unencrypted HTTP", "Missing Content-Security-Policy",
                      "No clickjacking protection", "Missing X-Content-Type-Options", "Missing Referrer-Policy",
                      "Missing Permissions-Policy", "Cookies missing the HttpOnly flag",
                      "Cookies missing the SameSite attribute", "Server software version disclosed",
                      "Technology disclosed in X-Powered-By", "robots.txt points to sensitive-looking paths",
                      "No security.txt contact file", "Risky HTTP methods advertised"):
            self.assertIn(title, self.result)

    def test_things_that_must_not_be_reported_on_plain_http(self):
        self.assertNotIn("Missing HSTS header", self.result)
        self.assertNotIn("Cookies missing the Secure flag", self.result)

    def test_severity_and_confidence_are_enums(self):
        self.assertIs(get(self.result, "Cookies missing the HttpOnly flag").severity, sc.Severity.MEDIUM)
        self.assertIs(get(self.result, "Server software version disclosed").confidence, sc.Confidence.SUSPECTED)
        self.assertIs(get(self.result, "Risky HTTP methods advertised").severity, sc.Severity.MEDIUM)

    def test_robots_only_lists_sensitive_paths(self):
        evidence = get(self.result, "robots.txt points to sensitive-looking paths").evidence
        self.assertIn("/admin/", evidence)
        self.assertNotIn("/images/", evidence)

    def test_cookie_values_are_never_stored(self):
        everything = repr(self.result.info) + "".join(s.full_description() for s in self.result)
        self.assertNotIn("SECRETVALUE123", everything)

    def test_info_and_ordering(self):
        self.assertEqual(self.result.info["title"], "Mwangi & Sons")
        self.assertEqual(self.result.info["allowed_methods"], ["GET", "HEAD", "OPTIONS", "TRACE", "PUT"])
        severities = [s.severity for s in self.result]
        self.assertEqual(severities, sorted(severities, reverse=True))
        self.assertGreater(self.result.info["requests_sent"], 3)
        self.assertIsNotNone(self.result.duration)

    def test_every_suggestion_is_tagged(self):
        self.assertTrue(all(s.full_description().startswith("[Automated scan - ") for s in self.result))


class TestSiteCheckerBehaviour(unittest.TestCase):
    def test_authorisation_and_input_validation(self):
        with self.assertRaises(sc.ScanNotAuthorised):
            sc.SiteChecker("http://localhost/")
        with self.assertRaises(sc.ScanNotAuthorised):
            sc.SiteChecker("http://localhost/", authorised=False)
        for bad in ("", "   ", "ftp://x.example", "http://", "http://user:pw@x.example",
                    "http://x.example:99999", "file:///etc/passwd"):
            with self.assertRaises(ValueError, msg=bad):          # InvalidTarget IS a ValueError
                sc.SiteChecker(bad, authorised=True)
        self.assertEqual(sc.SiteChecker.normalise("example.com/path"), "https://example.com/path")

    def test_unknown_optional_check_is_rejected(self):
        with self.assertRaises(sc.InvalidTarget):
            sc.SiteChecker("http://localhost/", authorised=True, enable=["lasers"])

    def test_progress_messages(self):
        server, port = make_server(WEAK_SITE)
        try:
            messages = []
            sc.SiteChecker(f"http://localhost:{port}/", authorised=True, progress=messages.append).run()
        finally:
            server.shutdown()
        self.assertEqual(messages[0], "Looking up DNS...")
        self.assertEqual(messages[-1], "Finished.")

    def test_redirects(self):
        server_off, p_off = make_server({"/": (302, [("Location", "http://other.example/steal")], b"")})
        server_same, p_same = make_server({"/": (301, [("Location", "/home")], b""),
                                           "/home": (200, [], b"<title>Home</title>")})
        server_loop, p_loop = make_server({"/": (302, [("Location", "/")], b"")})
        try:
            off = sc.SiteChecker(f"http://localhost:{p_off}/", authorised=True).run()
            same = sc.SiteChecker(f"http://localhost:{p_same}/", authorised=True).run()
            loop = sc.SiteChecker(f"http://localhost:{p_loop}/", authorised=True).run()
        finally:
            for s in (server_off, server_same, server_loop):
                s.shutdown()
        self.assertTrue(any("redirects to another host" in n for n in off.notes))
        self.assertTrue(off.info["final_url"].startswith(f"http://localhost:{p_off}"))
        self.assertTrue(same.info["final_url"].endswith("/home"))
        self.assertEqual(same.info["title"], "Home")
        self.assertEqual(loop.info["status"], 302)

    def test_failures_become_notes_not_crashes(self):
        refused = sc.SiteChecker("http://localhost:1/", authorised=True, timeout=2).run()
        self.assertEqual(len(refused), 0)
        self.assertTrue(any("Could not fetch" in n for n in refused.notes))
        nodns = sc.SiteChecker("http://no-such-host-xyz.invalid/", authorised=True, timeout=2).run()
        self.assertTrue(any("could not be resolved" in n for n in nodns.notes))
        hang = socket.socket()
        hang.bind(("127.0.0.1", 0))
        hang.listen(5)
        try:
            start = time.time()
            silent = sc.SiteChecker(f"http://localhost:{hang.getsockname()[1]}/", authorised=True,
                                    timeout=1).run()
            self.assertLess(time.time() - start, 8)
            self.assertTrue(any("Could not fetch" in n for n in silent.notes))
        finally:
            hang.close()

    def test_polite_delay_option_slows_the_scan(self):
        server, port = make_server(WEAK_SITE)
        try:
            start = time.time()
            result = sc.SiteChecker(f"http://localhost:{port}/", authorised=True, delay=0.1).run()
            elapsed = time.time() - start
        finally:
            server.shutdown()
        self.assertGreaterEqual(elapsed, 0.1 * (result.info["requests_sent"] - 1) * 0.9)


class TestOptionalChecks(unittest.TestCase):
    def test_ports(self):
        listeners = []
        for p in (6379, 8080):
            s = socket.socket()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("127.0.0.1", p))
                s.listen(5)
                listeners.append(s)
            except OSError:
                pass
        if len(listeners) < 2:
            for s in listeners:
                s.close()
            self.skipTest("ports 6379/8080 are in use on this computer")
        server, port = make_server(WEAK_SITE)
        try:
            result = sc.SiteChecker(f"http://localhost:{port}/", authorised=True, check_ports=True,
                                    ports=[6379, 8080, 3306, 23]).run()
            plain = sc.SiteChecker(f"http://localhost:{port}/", authorised=True, ports=[6379]).run()
        finally:
            server.shutdown()
            for s in listeners:
                s.close()
        self.assertIs(get(result, "Redis reachable from the internet (port 6379)").severity, sc.Severity.HIGH)
        self.assertIs(get(result, "Alternate web service reachable from the internet (port 8080)").severity,
                      sc.Severity.INFO)
        self.assertEqual(sorted(result.info["open_ports"]), ["6379 (Redis)", "8080 (Alternate web service)"])
        self.assertNotIn("open_ports", plain.info)                  # off unless switched on

    def test_exposed_files_need_real_looking_content(self):
        site = {"/": (200, [], b"<title>x</title>"),
                "/.git/HEAD": (200, [], b"ref: refs/heads/main\n"),
                "/.env": (200, [("Content-Type", "text/plain")], b"DB_PASSWORD=hunter2SECRET\nAPI_KEY=abc\n"),
                "/phpinfo.php": (200, [], b"<html>nothing here</html>")}
        spa = {path: (200, [("Content-Type", "text/html")], b"<html>app shell</html>")
               for path in ("/", "/.git/HEAD", "/.env", "/backup.zip", "/server-status", "/phpinfo.php", "/.DS_Store")}
        s1, p1 = make_server(site)
        s2, p2 = make_server(spa)
        try:
            found = sc.SiteChecker(f"http://localhost:{p1}/", authorised=True, enable=["exposed_files"]).run()
            noisy = sc.SiteChecker(f"http://localhost:{p2}/", authorised=True, enable=["exposed_files"]).run()
            off = sc.SiteChecker(f"http://localhost:{p1}/", authorised=True).run()
        finally:
            s1.shutdown()
            s2.shutdown()
        self.assertEqual(sorted(t for t in titles(found) if "exposed" in t),
                         ["Environment file exposed", "Git repository exposed"])
        self.assertEqual([t for t in titles(noisy) if "exposed" in t], [])      # no false alarms
        self.assertEqual([t for t in titles(off) if "exposed" in t], [])        # off by default
        blob = "".join(s.full_description() for s in found)
        self.assertNotIn("hunter2SECRET", blob)                                  # contents never stored

    def test_subdomains(self):
        real = socket.getaddrinfo

        def fake(host, *args, **kwargs):
            known = {"mail.example.test": "10.0.0.5", "dev.example.test": "10.0.0.6", "example.test": "10.0.0.1",
                     "www.example.test": "10.0.0.1"}
            if host in known:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (known[host], 0))]
            raise socket.gaierror("not found")
        ctx = sc.ScanContext("https://www.example.test", session=None)
        result = sc.SiteScanResult(ctx.url)
        socket.getaddrinfo = fake
        try:
            sc.SubdomainCheck().execute(ctx, result)
            self.assertEqual(sorted(result.info["subdomains"]),
                             ["dev.example.test (10.0.0.6)", "mail.example.test (10.0.0.5)",
                              "www.example.test (10.0.0.1)"])
            self.assertIs(result.suggestions[0].confidence, sc.Confidence.SUSPECTED)

            wild = sc.SiteScanResult(ctx.url)                    # wildcard DNS: everything resolves
            socket.getaddrinfo = lambda host, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.9.9.9", 0))]
            sc.SubdomainCheck().execute(ctx, wild)
            self.assertEqual(len(wild), 0)
            self.assertIn("wildcard", wild.notes[0])
        finally:
            socket.getaddrinfo = real

    def test_subdomains_skipped_for_ip(self):
        ctx = sc.ScanContext("http://127.0.0.1/", session=None)
        result = sc.SiteScanResult(ctx.url)
        sc.SubdomainCheck().execute(ctx, result)
        self.assertIn("not a domain name", result.notes[0])


# ===========================================================================
# HTTPS tests (need the 'cryptography' package to make test certificates)
# ===========================================================================
@unittest.skipUnless(HAVE_CRYPTO, "pip install cryptography to run the HTTPS tests")
class TestHttps(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        cls.hard = {
            "/": (200, [("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
                        ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                        ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
                        ("Permissions-Policy", "camera=()"), ("Server", "nginx"),
                        ("Set-Cookie", "sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax")], b"<title>Safe</title>"),
            "/.well-known/security.txt": (200, [], b"Contact: mailto:sec@example.com\n"),
            "/robots.txt": (200, [], b"User-agent: *\nDisallow: /images/\n"),
        }
        cls.servers = []
        cls.redirect, cls.redirect_port = cls.start({"/": (301, [("Location", "https://localhost/")], b"")})

    @classmethod
    def start(cls, routes, cert=None):
        server, port = make_server(routes, cert=cert)
        cls.servers.append(server)
        return server, port

    @classmethod
    def tearDownClass(cls):
        for server in cls.servers:
            server.shutdown()

    def https_site(self, name, routes=None, **cert_args):
        cert, key = make_cert(os.path.join(self.folder, name), **cert_args)
        server, port = self.start(routes or self.hard, cert=(cert, key))
        return cert, port

    def scan(self, cert, port, **kw):
        return sc.SiteChecker(f"https://localhost:{port}/", authorised=True, ca_file=cert,
                              http_port=kw.pop("http_port", self.redirect_port), **kw).run()

    def test_hardened_site_has_no_suggestions(self):
        cert, port = self.https_site("good")
        result = self.scan(cert, port)
        self.assertEqual(titles(result), [])
        self.assertTrue(result.info["http_redirects_to_https"])
        self.assertIn(result.info["tls_version"], ("TLSv1.2", "TLSv1.3"))
        self.assertTrue(85 <= result.info["certificate_days_left"] <= 90)
        self.assertEqual(result.info["certificate_issuer"], "localhost")

    def test_http_redirect_recognised_or_flagged(self):
        cert, port = self.https_site("redir")
        redirect, rport = self.start({"/": (301, [("Location", f"https://localhost:{port}/")], b"")})
        self.assertTrue(self.scan(cert, port, http_port=rport).info["http_redirects_to_https"])
        plain, pport = self.start({"/": (200, [], b"hi")})
        flagged = self.scan(cert, port, http_port=pport)
        self.assertEqual(get(flagged, "HTTP does not redirect to HTTPS").severity, sc.Severity.MEDIUM)

    def test_untrusted_certificate_is_high_and_scan_continues(self):
        cert, port = self.https_site("selfsigned")
        result = sc.SiteChecker(f"https://localhost:{port}/", authorised=True, http_port=self.redirect_port).run()
        self.assertEqual(get(result, "TLS certificate is not trusted").severity, sc.Severity.HIGH)
        self.assertEqual(result.info["status"], 200)

    def test_expired_wrong_host_and_expiring_soon(self):
        cert, port = self.https_site("expired", days_from=-100, days_to=-5)
        self.assertIn("TLS certificate has expired", self.scan(cert, port))
        cert, port = self.https_site("mismatch", dns=("other.example",))
        self.assertIn("TLS certificate does not match the host name", self.scan(cert, port))
        cert, port = self.https_site("soon", days_to=10)
        self.assertIs(get(self.scan(cert, port), "TLS certificate expires soon").severity, sc.Severity.MEDIUM)
        cert, port = self.https_site("verysoon", days_to=3)
        self.assertIs(get(self.scan(cert, port), "TLS certificate expires soon").severity, sc.Severity.HIGH)

    def test_weak_hsts(self):
        weak = dict(self.hard)
        weak["/"] = (200, [("Strict-Transport-Security", "max-age=60")] + self.hard["/"][1][1:], b"x")
        cert, port = self.https_site("weakhsts", routes=weak)
        self.assertEqual(titles(self.scan(cert, port)), ["Weak HSTS max-age"])

    def test_missing_hsts_and_secure_flag_on_https(self):
        bare = {"/": (200, [("Set-Cookie", "sessionid=1; Path=/")], b"x")}
        cert, port = self.https_site("bare", routes=bare)
        result = self.scan(cert, port)
        self.assertIn("Missing HSTS header", result)
        self.assertIs(get(result, "Cookies missing the Secure flag").severity, sc.Severity.MEDIUM)


# ===========================================================================
# Command-line runner
# ===========================================================================
class TestCommandLine(unittest.TestCase):
    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = sc.main(list(args))
        return code, out.getvalue(), err.getvalue()

    @classmethod
    def setUpClass(cls):
        cls.server, cls.port = make_server(WEAK_SITE)
        cls.url = f"http://localhost:{cls.port}/"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_refuses_without_authorised_flag(self):
        code, out, err = self.run_main(self.url)
        self.assertEqual(code, 1)
        self.assertIn("written permission", err)

    def test_text_report(self):
        code, out, _ = self.run_main(self.url, "--authorised")
        self.assertEqual(code, 0)
        self.assertIn("WEBSITE CHECK REPORT", out)

    def test_json_to_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "r.json")
            code, out, _ = self.run_main(self.url, "--authorised", "--format", "json", "--out", path)
            self.assertEqual(code, 0)
            with open(path, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["url"], self.url)

    def test_history_comparison(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "h.json")
            _, first, _ = self.run_main(self.url, "--authorised", "--history", path)
            self.assertIn("No earlier scan", first)
            _, second, _ = self.run_main(self.url, "--authorised", "--history", path)
            self.assertIn("0 new, 0 fixed, 0 changed severity", second)
            self.assertEqual(len(sc.ScanHistory(path)), 2)

    def test_unknown_optional_flag_combination_runs(self):
        code, out, _ = self.run_main(self.url, "--authorised", "--files", "--format", "html")
        self.assertEqual(code, 0)
        self.assertIn("<!doctype html>", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
