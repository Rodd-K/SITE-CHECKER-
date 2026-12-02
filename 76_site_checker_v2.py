# 76_site_checker_v2.py
# ============================================================================
# PASSIVE WEBSITE CHECKER, VERSION 2  -  the same job as script 75, rebuilt
# with the object-oriented ideas that finish the OOP topic.
# ----------------------------------------------------------------------------
# WHAT CHANGED FROM SCRIPT 75
#   75 had ONE big SiteChecker class with a method per check.
#   76 has a FAMILY of small classes. SiteChecker now only *coordinates*:
#   it holds a list of Check objects and asks each one to run().
#
# THE THREE TEACHING SESSIONS (search for "SESSION 1/2/3" in the comments)
#
#   SESSION 1 - Inheritance, abstract classes, polymorphism
#       BaseCheck (abstract parent)  ->  HeadersCheck, CookiesCheck, TlsCheck ...
#       Severity / Confidence        (Enum: a fixed set of named values)
#       @register_check              (a decorator that builds a plugin registry)
#       Class attributes vs instance attributes, @staticmethod, @classmethod
#
#   SESSION 2 - Dunder ("magic") methods, dataclasses, strategy pattern
#       SuggestedFinding: __str__ __repr__ __eq__ __hash__ __lt__
#       SiteScanResult  : __len__ __iter__ __contains__
#       HeaderRule      : a @dataclass
#       Reporter (abstract) -> TextReporter, JsonReporter, HtmlReporter
#
#   SESSION 3 - Context managers, serialisation, history, testing
#       HttpSession     : __enter__ / __exit__  ("with" statement)
#       ScanHistory     : saves scans as JSON, ScanDiff compares two scans
#       to_dict / from_dict on every model (same pattern as script 72)
#       77_test_site_checker_v2.py : unit tests written with unittest
#
# NEW CHECKS (all standard library only)
#       HttpMethodsCheck, EmailSecurityCheck (SPF/DMARC through a hand-built DNS
#       query), and three OPTIONAL checks that must be switched on:
#       ExposedFilesCheck, SubdomainCheck, PortsCheck.
#
# WHAT IT DOES NOT DO (unchanged): no attack payloads, never leaves the target
# host, cannot PROVE a vulnerability (every suggestion is Observed or
# Suspected), tests only TLS 1.2+.
#
# AUTHORISATION: only scan systems you have WRITTEN permission to test. The
# SiteChecker refuses to start unless authorised=True.
#
# COMPATIBLE WITH THE GUI: 74_audit_tracker_gui.py uses this file automatically
# when it sits in the same folder (it falls back to script 75 otherwise).
#
# RUN (command line):
#   python 76_site_checker_v2.py https://client.example --authorised
#   python 76_site_checker_v2.py https://client.example --authorised --format html --out report.html
#   python 76_site_checker_v2.py https://client.example --authorised --history scans.json
#   options: --ports --files --subdomains --email --delay 0.5 --timeout 8
# ============================================================================

import abc
import argparse
import enum
import functools
import html
import http.client
import ipaddress
import json
import os
import random
import re
import socket
import ssl
import struct
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

USER_AGENT = "AuditTracker-PassiveCheck/2.0 (authorised security assessment)"
MAX_REDIRECTS = 5
MAX_BODY_BYTES = 200_000
SEVERITY_WEIGHTS = {"CRITICAL": 10, "HIGH": 7, "MEDIUM": 4, "LOW": 1, "INFO": 0}
DEFAULT_PORTS = [21, 22, 23, 80, 443, 445, 1433, 3306, 3389, 5432, 6379,
                 8080, 8443, 9200, 27017]
SENSITIVE_PATH_WORDS = ("admin", "backup", "config", "private", "internal",
                        "staging", "test", "dev", "database", "sql", ".git",
                        "secret", "dump", "old", "tmp")
SESSION_WORDS = re.compile(r"(sess|token|auth|sid|jwt|login)", re.I)
COMMON_SUBDOMAINS = ("www", "mail", "dev", "test", "staging", "admin", "api",
                     "vpn", "ftp", "portal", "beta", "intranet")
RISKY_METHODS = ("TRACE", "PUT", "DELETE", "CONNECT")


# ============================================================================
# SESSION 1 - ENUMS: a fixed set of named values instead of loose strings.
# "High" typed twice can be misspelt; Severity.HIGH cannot.
# ============================================================================
@functools.total_ordering        # we write __lt__; total_ordering supplies >, <=, >=
class Severity(enum.Enum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    # SESSION 2 - OPERATOR OVERLOADING: this makes  Severity.HIGH > Severity.LOW  work.
    def __lt__(self, other):
        if not isinstance(other, Severity):
            return NotImplemented
        return self.value < other.value

    def __str__(self):                       # print(Severity.HIGH) shows "High"
        return self.name.capitalize()

    @property
    def weight(self):
        return SEVERITY_WEIGHTS[self.name]

    @classmethod
    def from_text(cls, text):
        """CLASSMETHOD used as a FACTORY: 'high' / 'High ' -> Severity.HIGH."""
        try:
            return cls[str(text).strip().upper()]
        except KeyError:
            raise ValueError(f"Unknown severity: {text!r}")


class Confidence(enum.Enum):
    OBSERVED = "Observed"       # directly seen in the response
    SUSPECTED = "Suspected"     # an inference a human must confirm

    def __str__(self):
        return self.value

    @classmethod
    def from_text(cls, text):
        for member in cls:
            if member.value.lower() == str(text).strip().lower():
                return member
        raise ValueError(f"Unknown confidence: {text!r}")


# Port number -> (service name, severity when reachable). None = normal service.
PORT_INFO = {
    21: ("FTP", Severity.MEDIUM), 22: ("SSH", Severity.INFO), 23: ("Telnet", Severity.HIGH),
    80: ("HTTP", None), 443: ("HTTPS", None), 445: ("SMB file sharing", Severity.HIGH),
    1433: ("Microsoft SQL Server", Severity.HIGH), 3306: ("MySQL", Severity.HIGH),
    3389: ("Remote Desktop (RDP)", Severity.HIGH), 5432: ("PostgreSQL", Severity.HIGH),
    6379: ("Redis", Severity.HIGH), 8080: ("Alternate web service", Severity.INFO),
    8443: ("Alternate HTTPS service", Severity.INFO), 9200: ("Elasticsearch", Severity.HIGH),
    27017: ("MongoDB", Severity.HIGH),
}


# ============================================================================
# EXCEPTION FAMILY (inheritance, including MULTIPLE inheritance)
#   ScanError is the parent. InvalidTarget ALSO inherits ValueError, so code
#   that catches ValueError (like the GUI) still catches bad addresses.
# ============================================================================
class ScanError(Exception):
    pass


class ScanNotAuthorised(ScanError):
    pass


class InvalidTarget(ScanError, ValueError):
    pass


class StopScan(ScanError):
    """A check found that continuing is pointless (e.g. the name does not exist)."""


class DnsError(ScanError):
    pass


# ============================================================================
# SESSION 2 - DUNDER METHODS on a model class.
# CLASS: SuggestedFinding - one possible weakness. Not yet an audit finding:
# the consultant reviews it first.
# ============================================================================
class SuggestedFinding:
    def __init__(self, check, title, severity, description, recommendation,
                 evidence="", confidence=Confidence.OBSERVED):
        self.check = check
        self.title = title
        # Accept either an Enum member or plain text, and always store the Enum.
        self.severity = severity if isinstance(severity, Severity) else Severity.from_text(severity)
        self.description = description
        self.recommendation = recommendation
        self.evidence = evidence
        self.confidence = (confidence if isinstance(confidence, Confidence)
                           else Confidence.from_text(confidence))

    @property
    def key(self):
        """What makes two suggestions 'the same finding' (used by == and history)."""
        return (self.check, self.title)

    # __eq__ answers "is this the SAME finding?"   __lt__ answers "is it LESS SEVERE?"
    # They are different questions, so they compare different things on purpose.
    def __eq__(self, other):
        if not isinstance(other, SuggestedFinding):
            return NotImplemented
        return self.key == other.key

    def __hash__(self):                      # objects used in sets/dicts need a hash
        return hash(self.key)

    def __lt__(self, other):
        if not isinstance(other, SuggestedFinding):
            return NotImplemented
        return self.severity < other.severity

    def __repr__(self):                      # for programmers / debugging
        return f"SuggestedFinding({self.check!r}, {self.title!r}, {self.severity!r})"

    def __str__(self):                       # for people: print(finding)
        return f"[{self.severity}] {self.title} ({self.confidence})"

    def full_description(self):
        """Text stored in the audit tracker, starting with a tag so a report
        reader can always tell this came from an automated scan."""
        text = f"[Automated scan - {self.confidence}] {self.description}"
        if self.evidence:
            text += f" Evidence: {self.evidence}"
        return text

    def to_dict(self):
        return {"check": self.check, "title": self.title, "severity": str(self.severity),
                "description": self.description, "recommendation": self.recommendation,
                "evidence": self.evidence, "confidence": str(self.confidence)}

    @classmethod
    def from_dict(cls, data):
        return cls(data["check"], data["title"], data["severity"], data["description"],
                   data["recommendation"], data.get("evidence", ""), data.get("confidence", "Observed"))


# ============================================================================
# CLASS: SiteScanResult - everything one scan learned. One OBJECT per scan.
# It behaves like a collection: len(result), "for f in result", "x in result".
# ============================================================================
class SiteScanResult:
    SCHEMA_VERSION = 2            # CLASS ATTRIBUTE: one value shared by every result

    def __init__(self, url):
        self.url = url
        self.info = {}              # facts about the site
        self.suggestions = []       # list of SuggestedFinding OBJECTS
        self.notes = []             # things that could not be checked, and why
        self.started = datetime.now(timezone.utc)
        self.finished = None

    def add(self, suggestion):
        self.suggestions.append(suggestion)

    def note(self, message):
        self.notes.append(message)

    # ---- behaves like a collection ---------------------------------------
    def __len__(self):
        return len(self.suggestions)

    def __iter__(self):               # most severe first
        return iter(self.sorted_suggestions())

    def __contains__(self, item):     # accepts a title or a SuggestedFinding
        if isinstance(item, SuggestedFinding):
            return item in self.suggestions
        return any(s.title == item for s in self.suggestions)

    def __str__(self):
        return f"Scan of {self.url}: {len(self)} suggestion(s), risk {self.risk_points}"

    # ---- helpers -----------------------------------------------------------
    def sorted_suggestions(self):
        return sorted(self.suggestions, reverse=True)      # uses SuggestedFinding.__lt__

    def counts(self):
        return {sev: sum(1 for s in self.suggestions if s.severity is sev)
                for sev in sorted(Severity, reverse=True)}

    @property
    def risk_points(self):
        return sum(s.severity.weight for s in self.suggestions)

    @property
    def duration(self):
        return (self.finished - self.started).total_seconds() if self.finished else None

    def to_dict(self):
        return {"schema_version": self.SCHEMA_VERSION, "url": self.url,
                "started": self.started.isoformat(),
                "finished": self.finished.isoformat() if self.finished else None,
                "info": json.loads(json.dumps(self.info, default=str)),   # JSON-safe copy
                "suggestions": [s.to_dict() for s in self.suggestions],
                "notes": list(self.notes)}

    @classmethod
    def from_dict(cls, data):
        result = cls(data["url"])
        result.started = datetime.fromisoformat(data["started"])
        result.finished = datetime.fromisoformat(data["finished"]) if data.get("finished") else None
        result.info = dict(data.get("info", {}))
        result.suggestions = [SuggestedFinding.from_dict(d) for d in data.get("suggestions", [])]
        result.notes = list(data.get("notes", []))
        return result


# ============================================================================
# SESSION 3 - CONTEXT MANAGER.
# CLASS: HttpResponse - what one request got back (a small data holder).
# CLASS: HttpSession  - sends the scanner's requests politely and is used with
#        "with HttpSession(...) as session:". __enter__ runs at the start of the
#        block and __exit__ ALWAYS runs at the end, even if an error happened.
# ============================================================================
class HttpResponse:
    def __init__(self, status, headers, body, url, chain=None, verified=True, left_host=None):
        self.status = status
        self.headers = headers
        self.body = body
        self.url = url
        self.chain = chain or []
        self.verified = verified
        self.left_host = left_host

    @property
    def ok(self):
        return 200 <= self.status < 400

    @property
    def text(self):
        return self.body.decode("utf-8", "replace")

    @property
    def is_https(self):
        return urlsplit(self.url).scheme == "https"

    @property
    def origin(self):
        parts = urlsplit(self.url)
        return f"{parts.scheme}://{parts.netloc}"

    def header(self, name, default=""):
        return self.headers.get(name) or default

    def header_all(self, name):
        return self.headers.get_all(name) or []

    def __repr__(self):
        return f"HttpResponse(status={self.status}, url={self.url!r})"


class HttpSession:
    def __init__(self, timeout=8, ca_file=None, delay=0.0, retries=1, stay_on_host=None):
        self.timeout = timeout
        self.ca_file = ca_file
        self.delay = delay                  # seconds to wait between requests (politeness)
        self.retries = retries              # extra attempts after a timeout / reset
        self.stay_on_host = (stay_on_host or "").lower()
        self.request_count = 0
        self._last_request = 0.0
        self._is_open = False

    def __enter__(self):
        self._is_open = True
        return self                         # this becomes the name after "as"

    def __exit__(self, exc_type, exc_value, traceback):
        self._is_open = False
        return False                        # False = do NOT hide an error that happened inside

    @property
    def is_open(self):
        return self._is_open

    def _pause(self):
        if self.delay:
            wait = self._last_request + self.delay - time.monotonic()
            if wait > 0:
                time.sleep(wait)

    def _connect(self, scheme, host, port, verify):
        if scheme == "https":
            if verify:
                context = ssl.create_default_context(cafile=self.ca_file)
            else:
                # ONLY to still read headers from a site whose certificate failed
                # checking. The bad certificate is reported by TlsCheck.
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            return http.client.HTTPSConnection(host, port, timeout=self.timeout, context=context)
        return http.client.HTTPConnection(host, port, timeout=self.timeout)

    def _send_once(self, scheme, host, port, path, method, verify):
        connection = self._connect(scheme, host, port, verify)
        try:
            self._pause()
            self.request_count += 1
            connection.request(method, path, headers={
                "User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close"})
            response = connection.getresponse()
            body = response.read(MAX_BODY_BYTES) if method == "GET" else b""
            self._last_request = time.monotonic()
            return response.status, response.msg, body
        finally:
            connection.close()

    def _send(self, scheme, host, port, path, method, verify):
        for attempt in range(self.retries + 1):
            try:
                return self._send_once(scheme, host, port, path, method, verify)
            except (socket.timeout, ConnectionResetError):
                if attempt == self.retries:
                    raise

    def fetch(self, url, method="GET", follow=True):
        """One request (plus redirects on the SAME host). Returns an HttpResponse."""
        if not self._is_open:
            raise ScanError("The session is closed: use it inside a 'with' block.")
        chain, verified, left_host, current = [], True, None, url
        for _ in range(MAX_REDIRECTS + 1):
            parts = urlsplit(current)
            host = parts.hostname
            port = parts.port or (443 if parts.scheme == "https" else 80)
            path = (parts.path or "/") + (("?" + parts.query) if parts.query else "")
            while True:
                try:
                    status, headers, body = self._send(parts.scheme, host, port, path, method, verified)
                    break
                except ssl.SSLCertVerificationError:
                    if not verified:
                        raise
                    verified = False        # retry once, still recording the problem
            location = headers.get("Location")
            if follow and status in (301, 302, 303, 307, 308) and location:
                nxt = urljoin(current, location)
                chain.append((status, current, nxt))
                if self.stay_on_host and (urlsplit(nxt).hostname or "").lower() != self.stay_on_host:
                    left_host = nxt         # never follow to another site
                    break
                current = nxt
                continue
            break
        return HttpResponse(status, headers, body, current, chain, verified, left_host)


# ============================================================================
# A tiny DNS client (SESSION 3 extra). Python's standard library cannot ask for
# TXT records, so we build the DNS packet ourselves with the struct module.
# EmailSecurityCheck uses it to read SPF and DMARC records.
# ============================================================================
class DnsResolver:
    TXT = 16

    def __init__(self, nameserver=None, port=53, timeout=3):
        self.nameserver = nameserver or self.system_nameserver()
        self.port = port
        self.timeout = timeout

    @staticmethod
    def system_nameserver():
        """First nameserver from /etc/resolv.conf (Linux/macOS). Falls back to
        8.8.8.8, which means the domain name is sent to Google DNS."""
        try:
            with open("/etc/resolv.conf", encoding="utf-8") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 2 and parts[0] == "nameserver" and ":" not in parts[1]:
                        return parts[1]
        except OSError:
            pass
        return "8.8.8.8"

    @staticmethod
    def build_query(name, query_id, qtype=TXT):
        header = struct.pack(">HHHHHH", query_id, 0x0100, 1, 0, 0, 0)   # recursion desired, 1 question
        labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.strip(".").split("."))
        return header + labels + b"\x00" + struct.pack(">HH", qtype, 1)

    @staticmethod
    def _skip_name(data, pos):
        while True:
            length = data[pos]
            if length == 0:
                return pos + 1
            if length & 0xC0 == 0xC0:       # compression pointer: 2 bytes, name ends here
                return pos + 2
            pos += 1 + length

    @classmethod
    def parse_txt_answers(cls, data, query_id):
        if len(data) < 12:
            raise DnsError("DNS reply too short.")
        rid, flags, qd, an, _, _ = struct.unpack(">HHHHHH", data[:12])
        if rid != query_id:
            raise DnsError("DNS reply did not match the question.")
        if flags & 0x0200:
            raise DnsError("DNS reply was truncated (too large for UDP).")
        if flags & 0x000F == 3:
            return []                       # NXDOMAIN: the name does not exist
        if flags & 0x000F != 0:
            raise DnsError(f"DNS server returned error code {flags & 0x000F}.")
        pos = 12
        for _ in range(qd):
            pos = cls._skip_name(data, pos) + 4
        records = []
        for _ in range(an):
            pos = cls._skip_name(data, pos)
            rtype, _, _, rdlength = struct.unpack(">HHIH", data[pos:pos + 10])
            pos += 10
            rdata = data[pos:pos + rdlength]
            pos += rdlength
            if rtype == cls.TXT:
                text, i = b"", 0
                while i < len(rdata):       # a TXT record is length-prefixed chunks
                    size = rdata[i]
                    text += rdata[i + 1:i + 1 + size]
                    i += 1 + size
                records.append(text.decode("utf-8", "replace"))
        return records

    def query_txt(self, name):
        query_id = random.randint(0, 65535)
        packet = self.build_query(name, query_id)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.timeout)
            sock.sendto(packet, (self.nameserver, self.port))
            try:
                data, _ = sock.recvfrom(4096)
            except socket.timeout:
                raise DnsError(f"DNS server {self.nameserver} did not answer in time.")
        return self.parse_txt_answers(data, query_id)


# ============================================================================
# CLASS: ScanContext - the shared facts every check can read: the target, the
# session, and the main page once it has been fetched.
# ============================================================================
class ScanContext:
    def __init__(self, url, session, timeout=8, ca_file=None, ports=None,
                 http_port=80, resolver=None):
        parts = urlsplit(url)
        self.url = url
        self.scheme = parts.scheme
        self.host = parts.hostname
        self.port = parts.port or (443 if parts.scheme == "https" else 80)
        self.session = session
        self.timeout = timeout
        self.ca_file = ca_file
        self.ports = list(ports) if ports else list(DEFAULT_PORTS)
        self.http_port = http_port
        self.resolver = resolver
        self.main = None                    # the main page HttpResponse, set by MainPageCheck
        self.addresses = []                 # IP addresses, set by DnsCheck

    @property
    def is_ip(self):
        try:
            ipaddress.ip_address(self.host)
            return True
        except ValueError:
            return False

    @property
    def parent_domain(self):
        """The host without a leading 'www.' (good enough here; a real tool
        would use the public-suffix list to find the registrable domain)."""
        return self.host[4:] if self.host.startswith("www.") else self.host


# ============================================================================
# SESSION 1 - INHERITANCE, ABSTRACT CLASSES, POLYMORPHISM
#
# BaseCheck is the PARENT. It cannot be used by itself: run() is declared
# @abstractmethod, so Python refuses to create a BaseCheck (or any child that
# forgets to write run()). Every child CLASS overrides run().
#
# POLYMORPHISM: SiteChecker calls  check.execute(ctx, result)  on every object
# in its list without knowing or caring which kind of check each one is.
# ============================================================================
class BaseCheck(abc.ABC):
    name = "base"               # CLASS ATTRIBUTES: children override these
    title = "Base check"
    optional = False            # optional checks run only when switched on
    registry = {}               # shared by ALL checks: name -> class (plugin registry)

    @abc.abstractmethod
    def run(self, ctx, result):
        """Look at the target and add SuggestedFinding objects to result."""

    def execute(self, ctx, result):
        """TEMPLATE METHOD: the same safety net around every check's run()."""
        try:
            self.run(ctx, result)
        except StopScan:
            raise                           # a deliberate "stop here" is passed upward
        except (OSError, ssl.SSLError, http.client.HTTPException, ValueError, ScanError) as problem:
            result.note(f"{self.title} could not be completed: {problem}")

    def __repr__(self):
        return f"<{type(self).__name__} name={self.name!r}>"


def register_check(cls):
    """DECORATOR: adds a Check class to BaseCheck.registry under its name.
    A new check becomes available by writing the class and putting this line
    above it - SiteChecker itself never needs editing."""
    BaseCheck.registry[cls.name] = cls
    return cls


@register_check
class DnsCheck(BaseCheck):
    name, title = "dns", "Looking up DNS"

    def run(self, ctx, result):
        try:
            records = socket.getaddrinfo(ctx.host, ctx.port, proto=socket.IPPROTO_TCP)
        except socket.gaierror as problem:
            raise StopScan(f"The name '{ctx.host}' could not be resolved ({problem}). Check the address.")
        addresses = []
        for record in records:
            if record[4][0] not in addresses:
                addresses.append(record[4][0])
        ctx.addresses = addresses
        result.info["ip_addresses"] = addresses
        try:
            result.info["reverse_dns"] = socket.gethostbyaddr(addresses[0])[0]
        except (OSError, IndexError):
            result.info["reverse_dns"] = None


@register_check
class MainPageCheck(BaseCheck):
    name, title = "page", "Fetching the main page"

    def run(self, ctx, result):
        try:
            main = ctx.session.fetch(ctx.url)
        except (OSError, http.client.HTTPException) as problem:
            raise StopScan(f"Could not fetch the main page: {problem}")
        ctx.main = main
        result.info["status"] = main.status
        result.info["final_url"] = main.url
        result.info["redirects"] = [f"{c[0]}: {c[1]} -> {c[2]}" for c in main.chain]
        if main.left_host:
            result.note(f"The site redirects to another host ({main.left_host}); "
                        "the scan stayed on the original host and did not follow it.")
        if main.status >= 400:
            result.note(f"The main page returned status {main.status}; header results may differ on real pages.")
        result.info["server"] = main.header("Server") or None
        title = re.search(r"<title[^>]*>(.*?)</title>", main.text, re.I | re.S)
        result.info["title"] = html.unescape(title.group(1).strip())[:120] if title else None
        hints = [f"{n}: {main.header(n)}" for n in ("Server", "X-Powered-By", "X-Generator", "Via")
                 if main.header(n)]
        generator = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', main.text, re.I)
        if generator:
            hints.append("Meta generator: " + generator.group(1)[:80])
        if "wp-content" in main.text:
            hints.append("Page references wp-content (looks like WordPress)")
        result.info["technology_hints"] = hints


@register_check
class HttpsRedirectCheck(BaseCheck):
    name, title = "https_redirect", "Checking HTTP to HTTPS redirect"

    def run(self, ctx, result):
        if ctx.main is None:
            return
        if ctx.scheme == "http":
            if not ctx.main.is_https:
                result.add(SuggestedFinding(
                    "https", "Website served over unencrypted HTTP", Severity.MEDIUM,
                    "The site answered over plain HTTP and did not move visitors to HTTPS, "
                    "so traffic can be read or altered on the network.",
                    "Install a TLS certificate, redirect all HTTP traffic to HTTPS and enable HSTS.",
                    evidence=f"Final address: {ctx.main.url}"))
            return
        probe = f"http://{ctx.host}:{ctx.http_port}/" if ctx.http_port != 80 else f"http://{ctx.host}/"
        try:
            reply = ctx.session.fetch(probe, follow=False)
        except (OSError, http.client.HTTPException):
            result.note("Plain HTTP port did not answer, so the HTTP to HTTPS redirect was not tested.")
            return
        location = reply.header("Location")
        if reply.status in (301, 302, 303, 307, 308) and location.lower().startswith("https://"):
            result.info["http_redirects_to_https"] = True
        else:
            result.info["http_redirects_to_https"] = False
            result.add(SuggestedFinding(
                "https", "HTTP does not redirect to HTTPS", Severity.MEDIUM,
                "The site can still be reached over unencrypted HTTP without being sent to the HTTPS version, "
                "so a visitor who types the plain address is exposed to interception.",
                "Redirect all HTTP requests to HTTPS (301) and enable HSTS.",
                evidence=f"{probe} answered with status {reply.status}"
                         + (f", Location: {location}" if location else "")))


# SESSION 2 - DATACLASS: Python writes __init__, __repr__ and __eq__ for us.
@dataclass(frozen=True)
class HeaderRule:
    header: str
    title: str
    severity: Severity
    description: str
    fix: str
    https_only: bool = False         # only expected on HTTPS pages
    must_equal: str = ""             # header must have exactly this value
    alternative: str = ""            # text in the CSP that also satisfies the rule
    evidence: str = "Header not present in the response."


@register_check
class HeadersCheck(BaseCheck):
    name, title = "headers", "Checking security headers"

    # DATA-DRIVEN design: adding a header rule = adding one line to this table.
    RULES = (
        HeaderRule("Strict-Transport-Security", "Missing HSTS header", Severity.MEDIUM,
                   "Without Strict-Transport-Security, browsers are not told to always use HTTPS for this site, "
                   "which allows downgrade and interception attacks on first visits or hostile networks.",
                   "Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains' on HTTPS responses.",
                   https_only=True),
        HeaderRule("Content-Security-Policy", "Missing Content-Security-Policy", Severity.MEDIUM,
                   "No Content-Security-Policy is sent, so the browser has no site-defined limit on which "
                   "scripts and resources may run. This makes the impact of any cross-site scripting flaw worse.",
                   "Define a Content-Security-Policy that allows only the sources the site needs."),
        HeaderRule("X-Frame-Options", "No clickjacking protection", Severity.LOW,
                   "Neither X-Frame-Options nor a CSP frame-ancestors rule is set, so other sites may be able "
                   "to embed these pages in a hidden frame and trick users into clicking.",
                   "Send 'X-Frame-Options: DENY' (or SAMEORIGIN) or a CSP 'frame-ancestors' directive.",
                   alternative="frame-ancestors",
                   evidence="Neither X-Frame-Options nor frame-ancestors found."),
        HeaderRule("X-Content-Type-Options", "Missing X-Content-Type-Options", Severity.LOW,
                   "Browsers may guess a file's type instead of trusting the declared one, which can turn an "
                   "uploaded or reflected file into executable content.",
                   "Send 'X-Content-Type-Options: nosniff'.",
                   must_equal="nosniff", evidence="Header missing or not set to nosniff."),
        HeaderRule("Referrer-Policy", "Missing Referrer-Policy", Severity.INFO,
                   "Without a Referrer-Policy, full page addresses (which can contain identifiers) may be sent "
                   "to other sites when users follow links.",
                   "Send 'Referrer-Policy: strict-origin-when-cross-origin' or stricter."),
        HeaderRule("Permissions-Policy", "Missing Permissions-Policy", Severity.INFO,
                   "The site does not restrict which browser features (camera, microphone, location) its pages "
                   "and embedded content may use.",
                   "Send a Permissions-Policy that disables features the site does not need."),
    )

    def run(self, ctx, result):
        main = ctx.main
        if main is None:
            return
        csp = main.header("Content-Security-Policy").lower()
        for rule in self.RULES:
            if rule.https_only and not main.is_https:
                continue
            value = main.header(rule.header)
            satisfied = bool(value) and (not rule.must_equal or value.lower() == rule.must_equal)
            if rule.alternative and rule.alternative in csp:
                satisfied = True
            if not satisfied:
                result.add(SuggestedFinding("headers", rule.title, rule.severity,
                                            rule.description, rule.fix, evidence=rule.evidence))
        hsts = main.header("Strict-Transport-Security")
        if main.is_https and hsts:
            age = re.search(r"max-age=(\d+)", hsts, re.I)
            if not age or int(age.group(1)) < 15_552_000:
                result.add(SuggestedFinding(
                    "headers", "Weak HSTS max-age", Severity.LOW,
                    "The HSTS lifetime is short or missing, which limits the protection it gives.",
                    "Use a max-age of at least 15552000 seconds (180 days); one year is common.",
                    evidence=f"Strict-Transport-Security: {hsts}"))


@register_check
class CookiesCheck(BaseCheck):
    name, title = "cookies", "Checking cookies"

    def run(self, ctx, result):
        if ctx.main is None:
            return
        result.info["cookie_names"] = []
        no_secure, no_httponly, no_samesite = [], [], []
        for raw in ctx.main.header_all("Set-Cookie"):    # names only: values are never kept
            pieces = [p.strip() for p in raw.split(";")]
            name = pieces[0].split("=", 1)[0].strip()
            flags = [p.lower() for p in pieces[1:]]
            result.info["cookie_names"].append(name)
            if ctx.main.is_https and "secure" not in flags:
                no_secure.append(name)
            if "httponly" not in flags:
                no_httponly.append(name)
            if not any(f.startswith("samesite") for f in flags):
                no_samesite.append(name)

        def severity(names):
            return Severity.MEDIUM if any(SESSION_WORDS.search(n) for n in names) else Severity.LOW

        if no_secure:
            result.add(SuggestedFinding(
                "cookies", "Cookies missing the Secure flag", severity(no_secure),
                "These cookies can be sent over unencrypted HTTP connections, where they can be stolen.",
                "Set the Secure attribute on every cookie, especially session cookies.",
                evidence="Cookie names: " + ", ".join(no_secure)))
        if no_httponly:
            result.add(SuggestedFinding(
                "cookies", "Cookies missing the HttpOnly flag", severity(no_httponly),
                "These cookies can be read by JavaScript, so a cross-site scripting flaw could steal them.",
                "Set HttpOnly on cookies that scripts do not need to read.",
                evidence="Cookie names: " + ", ".join(no_httponly)))
        if no_samesite:
            result.add(SuggestedFinding(
                "cookies", "Cookies missing the SameSite attribute", Severity.LOW,
                "Without SameSite, cookies are sent on cross-site requests, which helps cross-site request "
                "forgery attacks.",
                "Set SameSite=Lax (or Strict) unless cross-site use is genuinely needed.",
                evidence="Cookie names: " + ", ".join(no_samesite)))


@register_check
class DisclosureCheck(BaseCheck):
    name, title = "disclosure", "Looking for version disclosure"

    def run(self, ctx, result):
        if ctx.main is None:
            return
        server = ctx.main.header("Server")
        if re.search(r"\d+\.\d+", server):
            result.add(SuggestedFinding(
                "disclosure", "Server software version disclosed", Severity.LOW,
                "The Server header reveals the exact software version, which helps an attacker look up "
                "known weaknesses for that version. The version itself has NOT been checked against any "
                "vulnerability list - compare it with the vendor's security advisories.",
                "Hide version details in the server configuration and keep the software patched.",
                evidence=f"Server: {server}", confidence=Confidence.SUSPECTED))
        powered = ctx.main.header("X-Powered-By")
        if powered:
            result.add(SuggestedFinding(
                "disclosure", "Technology disclosed in X-Powered-By", Severity.LOW,
                "The X-Powered-By header names the framework or language behind the site"
                + (", including a version number" if re.search(r"\d", powered) else "") + ".",
                "Remove the X-Powered-By header.", evidence=f"X-Powered-By: {powered}"))


def _name_from(rdn_sequence):
    """Turns the certificate's nested name tuples into a short readable text."""
    if not rdn_sequence:
        return None
    wanted = {k: v for group in rdn_sequence for k, v in group}
    return wanted.get("commonName") or wanted.get("organizationName") or None


@register_check
class TlsCheck(BaseCheck):
    name, title = "tls", "Checking the TLS certificate"

    def run(self, ctx, result):
        if ctx.scheme != "https":
            result.note("TLS certificate not checked because the address is plain HTTP.")
            return
        context = ssl.create_default_context(cafile=ctx.ca_file)
        try:
            with socket.create_connection((ctx.host, ctx.port), timeout=ctx.timeout) as raw:
                with context.wrap_socket(raw, server_hostname=ctx.host) as tls:
                    cert = tls.getpeercert()
                    result.info["tls_version"] = tls.version()
                    result.info["tls_cipher"] = tls.cipher()[0]
        except ssl.SSLCertVerificationError as problem:
            reason = problem.verify_message or str(problem)
            lowered = reason.lower()
            if "expired" in lowered:
                title = "TLS certificate has expired"
            elif "hostname" in lowered or "doesn't match" in lowered or "not valid for" in lowered:
                title = "TLS certificate does not match the host name"
            else:
                title = "TLS certificate is not trusted"
            result.info["certificate_problem"] = reason
            result.add(SuggestedFinding(
                "tls", title, Severity.HIGH,
                "Browsers will show security warnings and users cannot be sure they are talking to the "
                "real site, which also makes interception attacks easier.",
                "Install a valid certificate from a trusted authority that covers this host name, and renew "
                "it before it expires.", evidence=reason))
            return
        expires = ssl.cert_time_to_seconds(cert["notAfter"])
        days_left = int((expires - time.time()) // 86400)
        result.info["certificate_expires"] = datetime.fromtimestamp(expires, timezone.utc).date().isoformat()
        result.info["certificate_days_left"] = days_left
        result.info["certificate_issuer"] = _name_from(cert.get("issuer"))
        result.info["certificate_subject"] = _name_from(cert.get("subject"))
        if days_left < 30:
            result.add(SuggestedFinding(
                "tls", "TLS certificate expires soon", Severity.HIGH if days_left < 7 else Severity.MEDIUM,
                "When the certificate expires, visitors will see security errors and the site may become "
                "unusable for many clients.",
                "Renew the certificate now and consider automatic renewal.",
                evidence=f"Expires on {result.info['certificate_expires']} ({days_left} days left)."))
        result.note("Only TLS 1.2 and newer are tested; legacy protocol support on the server was not checked.")


@register_check
class WellKnownCheck(BaseCheck):
    name, title = "well_known", "Checking robots.txt and security.txt"

    def run(self, ctx, result):
        if ctx.main is None:
            return
        origin = ctx.main.origin
        robots = ctx.session.fetch(origin + "/robots.txt")
        if robots.status == 200:
            paths = [line.split(":", 1)[1].strip() for line in robots.text.splitlines()
                     if line.lower().startswith("disallow:") and ":" in line]
            interesting = [p for p in paths if p and any(w in p.lower() for w in SENSITIVE_PATH_WORDS)]
            result.info["robots_disallow_count"] = len(paths)
            if interesting:
                result.add(SuggestedFinding(
                    "disclosure", "robots.txt points to sensitive-looking paths", Severity.LOW,
                    "robots.txt is public. Listing paths such as admin or backup areas tells anyone where to "
                    "look. This does not mean those areas are vulnerable - check that each one is properly "
                    "protected.",
                    "Protect sensitive areas with authentication rather than hiding them, and avoid listing "
                    "them in robots.txt.",
                    evidence="Disallowed paths: " + ", ".join(interesting[:6]),
                    confidence=Confidence.SUSPECTED))
        security = ctx.session.fetch(origin + "/.well-known/security.txt")
        if security.status == 200 and "contact:" in security.text.lower():
            result.info["security_txt"] = True
        else:
            result.info["security_txt"] = False
            result.add(SuggestedFinding(
                "disclosure", "No security.txt contact file", Severity.INFO,
                "There is no security.txt (RFC 9116) telling researchers how to report vulnerabilities "
                "responsibly.",
                "Publish /.well-known/security.txt with a Contact address.",
                evidence="/.well-known/security.txt not found or has no Contact field."))


# ---------------------------------------------------------------- new in v2 --
@register_check
class HttpMethodsCheck(BaseCheck):
    name, title = "http_methods", "Checking advertised HTTP methods"

    def run(self, ctx, result):
        if ctx.main is None:
            return
        reply = ctx.session.fetch(ctx.main.origin + "/", method="OPTIONS", follow=False)
        allow = reply.header("Allow")
        if not allow:
            return
        methods = [m.strip().upper() for m in allow.split(",") if m.strip()]
        result.info["allowed_methods"] = methods
        risky = [m for m in methods if m in RISKY_METHODS]
        if risky:
            result.add(SuggestedFinding(
                "methods", "Risky HTTP methods advertised",
                Severity.MEDIUM if "TRACE" in risky else Severity.LOW,
                "The server says it accepts HTTP methods that are rarely needed on a public site. "
                "TRACE can help cross-site attacks; PUT and DELETE can change content if they are not "
                "protected. The methods were NOT tested - only advertised.",
                "Disable methods the site does not need, and require authentication for the rest.",
                evidence="Allow: " + allow, confidence=Confidence.SUSPECTED))


@register_check
class EmailSecurityCheck(BaseCheck):
    name, title = "email_security", "Checking SPF and DMARC records"
    optional = True

    def run(self, ctx, result):
        if ctx.is_ip or "." not in ctx.host:
            result.note("SPF/DMARC were not checked because the target is not a domain name.")
            return
        resolver = ctx.resolver or DnsResolver(timeout=ctx.timeout)
        domain = ctx.parent_domain
        spf = [t for t in resolver.query_txt(domain) if t.lower().startswith("v=spf1")]
        dmarc = [t for t in resolver.query_txt("_dmarc." + domain) if t.lower().startswith("v=dmarc1")]
        result.info["spf_record"] = spf[0] if spf else None
        result.info["dmarc_record"] = dmarc[0] if dmarc else None
        if not spf:
            result.add(SuggestedFinding(
                "email", "No SPF record", Severity.MEDIUM,
                "Without SPF, anyone can send email that claims to come from this domain and receivers "
                "have no way to tell it is fake.",
                "Publish an SPF record listing the servers allowed to send mail for the domain.",
                evidence=f"No v=spf1 TXT record found for {domain}."))
        elif len(spf) > 1:
            result.add(SuggestedFinding(
                "email", "Multiple SPF records", Severity.MEDIUM,
                "A domain must have exactly one SPF record; several make SPF checks fail.",
                "Merge the SPF records into one.", evidence=" | ".join(spf)))
        else:
            record = spf[0].lower()
            if re.search(r"(?:^|\s)\+?all\b", record):
                result.add(SuggestedFinding(
                    "email", "SPF allows any sender", Severity.HIGH,
                    "The SPF record ends in 'all' without a restriction, so it authorises every server on "
                    "the internet to send mail as this domain.",
                    "End the record with '-all' (reject) or at least '~all' (soft fail).", evidence=spf[0]))
            elif "?all" in record:
                result.add(SuggestedFinding(
                    "email", "SPF is neutral (?all)", Severity.LOW,
                    "A neutral SPF policy gives receivers no guidance, so spoofed mail is not rejected.",
                    "Use '-all' once all legitimate senders are listed.", evidence=spf[0]))
            elif "~all" in record:
                result.add(SuggestedFinding(
                    "email", "SPF uses soft fail (~all)", Severity.INFO,
                    "Soft fail marks forged mail as suspicious but does not ask receivers to reject it.",
                    "Move to '-all' when you are confident every legitimate sender is listed.",
                    evidence=spf[0]))
        if not dmarc:
            result.add(SuggestedFinding(
                "email", "No DMARC record", Severity.MEDIUM,
                "Without DMARC the domain owner has no policy or reporting for forged email.",
                "Publish a DMARC record at _dmarc.<domain>, starting with p=none and moving to quarantine "
                "or reject.", evidence=f"No v=DMARC1 TXT record found at _dmarc.{domain}."))
        elif re.search(r"\bp=none\b", dmarc[0].lower()):
            result.add(SuggestedFinding(
                "email", "DMARC policy is monitor-only (p=none)", Severity.LOW,
                "A p=none policy reports forged mail but does not ask receivers to block it.",
                "Move to p=quarantine and then p=reject once reports look clean.", evidence=dmarc[0]))


@register_check
class ExposedFilesCheck(BaseCheck):
    name, title = "exposed_files", "Looking for exposed files"
    optional = True
    # path -> (title, severity, function that decides from the response if it is REAL)
    PROBES = {
        "/.git/HEAD": ("Git repository exposed", Severity.HIGH,
                       lambda r: r.text.startswith("ref:")),
        "/.env": ("Environment file exposed", Severity.HIGH,
                  lambda r: "html" not in r.header("Content-Type").lower()
                  and re.search(r"^[A-Z][A-Z0-9_]*=", r.text, re.M) is not None),
        "/backup.zip": ("Backup archive exposed", Severity.HIGH,
                        lambda r: r.body.startswith(b"PK\x03\x04")),
        "/server-status": ("Apache status page exposed", Severity.MEDIUM,
                           lambda r: "Apache Server Status" in r.text),
        "/phpinfo.php": ("phpinfo() page exposed", Severity.MEDIUM,
                         lambda r: "PHP Version" in r.text or "phpinfo()" in r.text),
        "/.DS_Store": ("macOS folder listing file exposed", Severity.LOW,
                       lambda r: r.body.startswith(b"\x00\x00\x00\x01Bud1")),
    }

    def run(self, ctx, result):
        if ctx.main is None:
            return
        for path, (title, severity, looks_real) in self.PROBES.items():
            reply = ctx.session.fetch(ctx.main.origin + path, follow=False)
            # The content must LOOK like the real file: a site that answers 200 to
            # every address would otherwise make every probe a false alarm.
            if reply.status == 200 and looks_real(reply):
                result.add(SuggestedFinding(
                    "files", title, severity,
                    f"The address {path} returns content that looks like the real file. Files like this can "
                    "reveal source code, passwords or internal details. The file contents were NOT stored.",
                    "Remove the file from the web root or block access to it, then rotate any secrets it held.",
                    evidence=f"{path} returned status 200 with matching content."))


@register_check
class SubdomainCheck(BaseCheck):
    name, title = "subdomains", "Looking for related subdomains"
    optional = True

    def run(self, ctx, result):
        if ctx.is_ip or "." not in ctx.host:
            result.note("Subdomains were not checked because the target is not a domain name.")
            return
        domain = ctx.parent_domain

        def resolve(word):
            try:
                return word, socket.getaddrinfo(f"{word}.{domain}", None)[0][4][0]
            except OSError:
                return word, None

        wildcard = resolve("zz-" + str(random.randint(10**6, 10**7)))[1]
        if wildcard:
            result.note("The domain answers for ANY subdomain (wildcard DNS), so subdomain discovery "
                        "would be meaningless and was skipped.")
            return
        with ThreadPoolExecutor(max_workers=8) as pool:
            found = [(w, ip) for w, ip in pool.map(resolve, COMMON_SUBDOMAINS) if ip]
        result.info["subdomains"] = [f"{w}.{domain} ({ip})" for w, ip in found]
        if found:
            result.add(SuggestedFinding(
                "subdomains", f"Related subdomains found ({len(found)})", Severity.INFO,
                "These names exist in DNS. Each is a separate system that may be outside the agreed scope "
                "or may be forgotten and unpatched.",
                "Confirm each subdomain is in scope, maintained and protected, and remove unused ones.",
                evidence=", ".join(f"{w}.{domain}" for w, _ in found), confidence=Confidence.SUSPECTED))


@register_check
class PortsCheck(BaseCheck):
    name, title = "ports", "Checking common ports"
    optional = True

    def run(self, ctx, result):
        if not ctx.addresses:
            return
        target = ctx.addresses[0]

        def probe(port):
            try:
                with socket.create_connection((target, port), timeout=min(ctx.timeout, 2)):
                    return port
            except OSError:
                return None

        with ThreadPoolExecutor(max_workers=8) as pool:
            open_ports = sorted(p for p in pool.map(probe, ctx.ports) if p is not None)
        result.info["open_ports"] = [f"{p} ({PORT_INFO.get(p, ('unknown',))[0]})" for p in open_ports]
        for port in open_ports:
            name, severity = PORT_INFO.get(port, (f"port {port}", Severity.INFO))
            if severity is None:
                continue
            result.add(SuggestedFinding(
                "ports", f"{name} reachable from the internet (port {port})", severity,
                f"The service on port {port} accepts connections. An open port is not a vulnerability by "
                "itself, but exposing database, file-sharing or remote-administration services to the "
                "internet is a common cause of compromise. Confirm whether this exposure is intended.",
                "Close the port at the firewall or restrict it to trusted addresses (VPN or allow-list), "
                "and make sure the service is patched and requires strong authentication.",
                evidence=f"{target}:{port} accepted a TCP connection."))


# ============================================================================
# CLASS: SiteChecker - the COORDINATOR. It owns a list of Check objects
# (COMPOSITION) and runs them in order. Note how little it knows about the
# individual checks: that is the benefit of polymorphism.
# ============================================================================
class SiteChecker:
    DEFAULT_CHECKS = ("dns", "page", "https_redirect", "headers", "cookies",
                      "disclosure", "tls", "well_known", "http_methods")
    OPTIONAL_CHECKS = ("ports", "exposed_files", "subdomains", "email_security")

    def __init__(self, url, authorised=False, check_ports=False, enable=(), timeout=8,
                 ca_file=None, ports=None, http_port=80, delay=0.0, resolver=None,
                 checks=None, progress=None):
        if not authorised:
            raise ScanNotAuthorised(
                "Scanning needs confirmation that you have written permission "
                "from the owner of the target.")
        self.url = self.normalise(url)
        parts = urlsplit(self.url)
        self.scheme, self.host = parts.scheme, parts.hostname
        self.port = parts.port or (443 if self.scheme == "https" else 80)
        self.timeout, self.ca_file, self.ports = timeout, ca_file, ports
        self.http_port, self.delay, self.resolver = http_port, delay, resolver
        self.progress = progress or (lambda message: None)
        enabled = set(enable) | ({"ports"} if check_ports else set())
        unknown = enabled - set(self.OPTIONAL_CHECKS)
        if unknown:
            raise InvalidTarget(f"Unknown optional check(s): {', '.join(sorted(unknown))}")
        # Callers may pass their OWN list of Check objects (dependency injection).
        self.checks = list(checks) if checks is not None else self.build_checks(enabled)
        for check in self.checks:
            if not isinstance(check, BaseCheck):
                raise TypeError(f"{check!r} is not a BaseCheck object")
        self.result = None

    @classmethod
    def build_checks(cls, enabled=()):
        """FACTORY: turn check NAMES into check OBJECTS using the registry."""
        names = list(cls.DEFAULT_CHECKS) + [n for n in cls.OPTIONAL_CHECKS if n in enabled]
        return [BaseCheck.registry[name]() for name in names]

    @staticmethod
    def normalise(url):
        """'example.com' -> 'https://example.com'. Only http and https allowed."""
        url = (url or "").strip()
        if not url:
            raise InvalidTarget("Enter a website address.")
        if "://" not in url:
            url = "https://" + url
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise InvalidTarget("Only http:// and https:// addresses can be checked.")
        if not parts.hostname:
            raise InvalidTarget("That address has no host name.")
        if "@" in parts.netloc:
            raise InvalidTarget("Addresses containing a username or password are not accepted.")
        try:
            parts.port
        except ValueError:
            raise InvalidTarget("That address has an invalid port number.")
        return url

    def run(self):
        result = self.result = SiteScanResult(self.url)
        result.info["host"] = self.host
        with HttpSession(timeout=self.timeout, ca_file=self.ca_file, delay=self.delay,
                         stay_on_host=self.host) as session:
            ctx = ScanContext(self.url, session, self.timeout, self.ca_file, self.ports,
                              self.http_port, self.resolver)
            for check in self.checks:
                self.progress(check.title + "...")
                try:
                    check.execute(ctx, result)           # POLYMORPHISM: any kind of check
                except StopScan as stop:
                    result.note(str(stop))
                    break
            result.info["requests_sent"] = session.request_count
        result.finished = datetime.now(timezone.utc)
        self.progress("Finished.")
        return result


# ============================================================================
# SESSION 2 - STRATEGY PATTERN: one job (turn a result into a document), several
# interchangeable classes. Reporter is the abstract parent; each child decides
# the format. Code that has a Reporter never needs to know which one it is.
# ============================================================================
class Reporter(abc.ABC):
    name = "base"
    extension = ".txt"
    registry = {}

    @abc.abstractmethod
    def render(self, result):
        """Return the report as one string."""

    def save(self, result, path):
        """TEMPLATE METHOD: every reporter saves the same way."""
        with open(path, "w", encoding="utf-8") as f:
            f.write(self.render(result))
        return path

    @classmethod
    def create(cls, name):
        """FACTORY: Reporter.create('html') -> an HtmlReporter object."""
        try:
            return cls.registry[name.lower()]()
        except KeyError:
            raise ValueError(f"Unknown report format {name!r}. Choose from: {', '.join(cls.registry)}")

    @classmethod
    def for_path(cls, path):
        """Pick the reporter from a file name such as report.html."""
        extension = os.path.splitext(path)[1].lower()
        for reporter_class in cls.registry.values():
            if reporter_class.extension == extension:
                return reporter_class()
        return cls.create("text")


def register_reporter(cls):
    Reporter.registry[cls.name] = cls
    return cls


@register_reporter
class TextReporter(Reporter):
    name, extension = "text", ".txt"

    def render(self, result):
        line = "=" * 70
        out = [line, "WEBSITE CHECK REPORT", line,
               f"Target       : {result.url}",
               f"Scanned (UTC): {result.started:%Y-%m-%d %H:%M:%S}",
               f"Suggestions  : {len(result)}   risk points: {result.risk_points}",
               "By severity  : " + ", ".join(f"{sev} {n}" for sev, n in result.counts().items()), ""]
        for s in result:
            out += [f"[{s.severity}] ({s.confidence}) {s.title}",
                    f"    What was seen : {s.description}"]
            if s.evidence:
                out.append(f"    Evidence      : {s.evidence}")
            out += [f"    Recommended   : {s.recommendation}", ""]
        if not len(result):
            out += ["No suggestions.", ""]
        out.append("SITE INFORMATION")
        for key, value in result.info.items():
            if isinstance(value, (list, tuple)):
                value = "; ".join(str(v) for v in value) or "-"
            out.append(f"  {key.replace('_', ' '):<24}: {value}")
        if result.notes:
            out += ["", "NOTES AND LIMITS"] + [f"  - {n}" for n in result.notes]
        out += ["", "These are automated SUGGESTIONS. Confirm each one before reporting it.", ""]
        return "\n".join(out)


@register_reporter
class JsonReporter(Reporter):
    name, extension = "json", ".json"

    def render(self, result):
        return json.dumps(result.to_dict(), indent=2)


@register_reporter
class HtmlReporter(Reporter):
    name, extension = "html", ".html"
    COLOURS = {"Critical": "#b42318", "High": "#d9480f", "Medium": "#b7791f",
               "Low": "#1d6fa5", "Info": "#667085"}

    def render(self, result):
        e = html.escape                      # EVERYTHING from the target is escaped:
        rows = []                            # a hostile site must not inject script into the report
        for s in result:
            colour = self.COLOURS[str(s.severity)]
            rows.append(
                f"<tr><td style='color:{colour};font-weight:bold'>{e(str(s.severity))}</td>"
                f"<td>{e(str(s.confidence))}</td><td><b>{e(s.title)}</b><br>{e(s.description)}"
                f"<br><i>Evidence:</i> {e(s.evidence or '-')}<br><i>Fix:</i> {e(s.recommendation)}</td></tr>")
        info = "".join(f"<tr><td>{e(str(k).replace('_', ' '))}</td><td>{e(str(v))}</td></tr>"
                       for k, v in result.info.items())
        notes = "".join(f"<li>{e(n)}</li>" for n in result.notes)
        return (
            "<!doctype html><html><head><meta charset='utf-8'><title>Website check report</title>"
            "<style>body{font-family:sans-serif;max-width:900px;margin:2em auto;padding:0 1em}"
            "table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:6px;"
            "vertical-align:top;text-align:left}th{background:#14213d;color:#fff}</style></head><body>"
            f"<h1>Website check report</h1><p><b>Target:</b> {e(result.url)}<br>"
            f"<b>Scanned (UTC):</b> {result.started:%Y-%m-%d %H:%M:%S}<br>"
            f"<b>Suggestions:</b> {len(result)} &nbsp; <b>Risk points:</b> {result.risk_points}</p>"
            "<h2>Suggested findings</h2>"
            + ("<table><tr><th>Severity</th><th>Confidence</th><th>Details</th></tr>" + "".join(rows) + "</table>"
               if rows else "<p>No suggestions.</p>")
            + f"<h2>Site information</h2><table>{info}</table>"
            + (f"<h2>Notes and limits</h2><ul>{notes}</ul>" if notes else "")
            + "<p><i>These are automated suggestions. Confirm each one before reporting it.</i></p>"
            "</body></html>")


# ============================================================================
# SESSION 3 - HISTORY AND COMPARISON
# ScanDiff compares two results using SuggestedFinding.__eq__/__hash__ (same
# check + same title = the same finding). ScanHistory stores scans as JSON.
# ============================================================================
class ScanDiff:
    def __init__(self, old, new):
        self.old, self.new = old, new
        old_by_key = {s.key: s for s in old.suggestions}
        new_by_key = {s.key: s for s in new.suggestions}
        self.new_findings = [s for k, s in new_by_key.items() if k not in old_by_key]
        self.fixed_findings = [s for k, s in old_by_key.items() if k not in new_by_key]
        self.unchanged = [s for k, s in new_by_key.items()
                          if k in old_by_key and old_by_key[k].severity is s.severity]
        self.changed = [(old_by_key[k], s) for k, s in new_by_key.items()
                        if k in old_by_key and old_by_key[k].severity is not s.severity]

    @property
    def has_changes(self):
        return bool(self.new_findings or self.fixed_findings or self.changed)

    def __str__(self):
        lines = [f"Comparison with the scan of {self.old.started:%Y-%m-%d %H:%M}:",
                 f"  {len(self.new_findings)} new, {len(self.fixed_findings)} fixed, "
                 f"{len(self.changed)} changed severity, {len(self.unchanged)} unchanged"]
        lines += [f"  NEW      {s}" for s in self.new_findings]
        lines += [f"  FIXED    {s}" for s in self.fixed_findings]
        lines += [f"  CHANGED  {a.title}: {a.severity} -> {b.severity}" for a, b in self.changed]
        return "\n".join(lines)


class ScanHistory:
    def __init__(self, path="scan_history.json"):
        self.path = path
        self._records = []
        if os.path.exists(path):
            self.load()

    def __len__(self):
        return len(self._records)

    def __iter__(self):                      # yields SiteScanResult OBJECTS, oldest first
        return (SiteScanResult.from_dict(r) for r in self._records)

    def add(self, result):
        self._records.append(result.to_dict())
        self.save()

    def scans_for(self, url):
        return [r for r in self if r.url == url]

    def previous(self, url):
        """The most recent saved scan of this address, or None."""
        scans = self.scans_for(url)
        return scans[-1] if scans else None

    def save(self):
        temp = self.path + ".tmp"
        with open(temp, "w", encoding="utf-8") as f:
            json.dump({"schema_version": SiteScanResult.SCHEMA_VERSION, "scans": self._records}, f, indent=2)
        os.replace(temp, self.path)          # safe swap: never leaves half a file

    def load(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            self._records = list(data["scans"])
        except (OSError, ValueError, KeyError, TypeError):
            raise ScanError(f"{self.path} is not a valid scan history file.")


# ============================================================================
# Command-line runner (the only part that prints)
# ============================================================================
def main(argv=None):
    parser = argparse.ArgumentParser(description="Passive website checker (authorised use only).")
    parser.add_argument("url")
    parser.add_argument("--authorised", action="store_true",
                        help="I have written permission from the owner to test this target")
    parser.add_argument("--ports", action="store_true", help="also check common service ports")
    parser.add_argument("--files", action="store_true", help="also probe for exposed files (.git, .env ...)")
    parser.add_argument("--subdomains", action="store_true", help="also look for related subdomains")
    parser.add_argument("--email", action="store_true", help="also check SPF and DMARC records")
    parser.add_argument("--format", default="text", choices=sorted(Reporter.registry))
    parser.add_argument("--out", help="write the report to this file instead of the screen")
    parser.add_argument("--history", help="scan history file: compare with the last scan, then save this one")
    parser.add_argument("--delay", type=float, default=0.0, help="seconds to wait between requests")
    parser.add_argument("--timeout", type=float, default=8)
    args = parser.parse_args(argv)

    enable = [name for flag, name in ((args.ports, "ports"), (args.files, "exposed_files"),
                                      (args.subdomains, "subdomains"), (args.email, "email_security")) if flag]
    try:
        checker = SiteChecker(args.url, authorised=args.authorised, enable=enable, delay=args.delay,
                              timeout=args.timeout,
                              progress=lambda m: print(m, file=sys.stderr))
    except ScanError as problem:
        print(f"Not started: {problem}", file=sys.stderr)
        return 1
    result = checker.run()
    reporter = Reporter.create(args.format)
    if args.out:
        reporter.save(result, args.out)
        print(f"Report saved to {args.out}")
    else:
        print(reporter.render(result))
    if args.history:
        history = ScanHistory(args.history)
        previous = history.previous(result.url)
        print("\n" + (str(ScanDiff(previous, result)) if previous else "No earlier scan of this address to compare with."))
        history.add(result)
    return 0


if __name__ == "__main__":
    if len(sys.argv) == 1:                      # no arguments given (e.g. Code Runner)
        target = input("Website address: ").strip()
        sys.exit(main([target, "--authorised"]))
    sys.exit(main())
