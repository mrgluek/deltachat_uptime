"""/gping: one measurement through the public Globalping API (https://api.globalping.io, spec at
https://api.globalping.io/v1/spec.yaml), run from probes in the places the user names.

What goes over the wire per command: one POST /v1/measurements and then GET /v1/measurements/{id} with a
pause of at least 1 s after each answer (the API allows 2 requests per second and measurement), up to a
deadline. Nothing else: no per-probe, per-location or per-address call.

Only public targets leave this process. A host name is resolved here first (off the event loop) and refused when
any of its addresses is private, loopback, link-local, CGNAT or reserved; the probes resolve the name again
themselves, so for names this is a guard against asking about our own internal hosts, not a pin.

The hourly budget is an in-memory sliding window counting probes (the API counts one test per probe), so a
command costs nothing in the database. The optional token (GLOBALPING_TOKEN) is read from the environment,
sent only in the Authorization header and never logged.
"""
import asyncio
import collections
import ipaddress
import logging
import os
import re
import shlex
import socket
import time
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import aiohttp

logger = logging.getLogger("deltachat_uptime.globalping")

API_URL = "https://api.globalping.io"
DEFAULT_LOCATIONS = ["RU", "DE", "NL", "US"]
MAX_LOCATIONS = 8
MAX_PROBES = 10                 # per command, whatever "limit" says
LOCATION_MAX_CHARS = 64
BUDGET_WINDOW = 3600.0
MAX_IN_FLIGHT = 2               # commands waiting for results at once
PROBE_TIMEOUT = 15              # seconds each probe may take (API range 5-30)
MTR_PROBE_TIMEOUT = 25
RESULT_GRACE = 15               # the API asks for 10+ s on top of the probe timeout
POLL_PAUSES = (1.0, 1.0, 1.5, 2.0, 2.0, 3.0)   # after each answer; the last one repeats. 2 GET/s is the limit
GUARD_DNS_TIMEOUT = 5.0
REPLY_MAX_PROBES = MAX_PROBES

DNS_RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "HTTPS", "SRV")


def _env_int(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name, "").strip() or default))
    except ValueError:
        return default


def hourly_budget() -> int:
    """Tests (probes) per hour this bot may spend: GLOBALPING_BUDGET_PER_HOUR, default 200 (the API gives
    250 to anonymous callers and 500 with a free account token)."""
    return _env_int("GLOBALPING_BUDGET_PER_HOUR", 200)


class GpingError(Exception):
    """Something to tell the user as it is (never contains the token)."""


class GuardError(GpingError):
    pass


class BudgetExceeded(GpingError):
    pass


class RateLimited(GpingError):
    """HTTP 429 from the API; `wait` is how long it asked us to stay away."""

    def __init__(self, message: str, wait: float):
        super().__init__(message)
        self.wait = wait


# ---------------------------------------------------------------- budget

class Budget:
    """Sliding one-hour window of (time, cost). Memory only; the lock makes it safe from any thread."""

    def __init__(self, clock=time.monotonic):
        import threading
        self._clock = clock
        self._lock = threading.Lock()
        self._spent = collections.deque()
        self._blocked_until = 0.0     # set after an HTTP 429: no call before the API says it is over

    def _trim(self, now):
        while self._spent and now - self._spent[0][0] >= BUDGET_WINDOW:
            self._spent.popleft()

    def used(self) -> int:
        with self._lock:
            self._trim(self._clock())
            return sum(c for _, c in self._spent)

    def reserve(self, cost: int, limit: int | None = None):
        """Takes `cost` tests or raises BudgetExceeded. Returns a token to refund() with."""
        limit = hourly_budget() if limit is None else limit
        with self._lock:
            now = self._clock()
            self._trim(now)
            if now < self._blocked_until:
                raise BudgetExceeded(f"Globalping asked us to wait: try again in {int(self._blocked_until - now) + 1} s.")
            used = sum(c for _, c in self._spent)
            if used + cost > limit:
                wait = int(BUDGET_WINDOW - (now - self._spent[0][0])) + 1 if self._spent else 0
                raise BudgetExceeded(
                    f"Hourly /gping budget used up ({used} of {limit} tests, this needs {cost}). "
                    f"Room frees up in about {max(1, wait // 60)} min.")
            entry = (now, cost)
            self._spent.append(entry)
            return entry

    def refund(self, entry, keep: int = 0):
        """Gives back what a measurement did not use (keep = tests that were used after all)."""
        with self._lock:
            try:
                index = self._spent.index(entry)
            except ValueError:
                return
            give = entry[1] - keep
            if give <= 0:
                return
            del self._spent[index]
            if keep > 0:
                self._spent.insert(index, (entry[0], keep))

    def block_for(self, seconds: float):
        with self._lock:
            self._blocked_until = max(self._blocked_until, self._clock() + max(1.0, min(float(seconds), BUDGET_WINDOW)))

    def reset(self):
        with self._lock:
            self._spent.clear()
            self._blocked_until = 0.0


BUDGET = Budget()
_in_flight = 0


# ---------------------------------------------------------------- guard

_NAME_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)+$")
_INTERNAL_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".localdomain", ".home.arpa", ".intranet",
                      ".corp", ".home", ".private", ".test", ".invalid", ".example", ".onion")


_YGGDRASIL_NET = ipaddress.ip_network("200::/7")   # an overlay network: only nodes on it can reach these addresses

# getaddrinfo errors that mean "this name has no address", as opposed to a lookup that failed
_UNRESOLVED_ERRNOS = frozenset(getattr(socket, n) for n in ("EAI_NONAME", "EAI_NODATA") if hasattr(socket, n))


def is_public_ip(ip) -> bool:
    """True only for globally routable unicast addresses. Private, loopback, link-local, CGNAT (100.64/10),
    documentation, benchmarking, multicast, unspecified and other reserved ranges are not public."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif ip.sixtofour or (ip.teredo is not None) or ip.is_site_local:
            return False   # tunnels that embed an IPv4 address, and deprecated site-local fec0::/10
    return bool(ip.is_global) and not (ip.is_multicast or ip.is_reserved or ip.is_unspecified
                                       or ip.is_loopback or ip.is_link_local or ip.is_private)


def literal_ip(host: str):
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None


async def ensure_public_host(host: str, *, resolver=None, allow_unresolved: bool = False) -> str:
    """Returns the normalized host or raises GuardError. A literal address is checked as it is; a name is
    resolved here and every address it resolves to must be public. `allow_unresolved` lets a name through that has
    no address records at all (a `dns ... MX` question about a mail-only domain); one that resolves is still checked.
    `resolver` is for tests."""
    host = (host or "").strip().strip("[]").rstrip(".").lower()
    if not host:
        raise GuardError("No target given.")
    ip = literal_ip(host)
    if ip is not None:
        if not is_public_ip(ip):
            if isinstance(ip, ipaddress.IPv6Address) and ip in _YGGDRASIL_NET:
                raise GuardError("Refused: Yggdrasil addresses (200::/7) are not reachable from Globalping's probes. "
                                 "Use /ping, which checks them from this node.")
            raise GuardError("Refused: only public addresses are sent to Globalping.")
        return str(ip)
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise GuardError("Invalid host name.")
    if not _NAME_RE.match(host) or host.endswith(_INTERNAL_SUFFIXES) or "." not in host:
        raise GuardError("Refused: only public host names are sent to Globalping.")
    try:
        if resolver is not None:
            addresses = await asyncio.wait_for(resolver(host), GUARD_DNS_TIMEOUT)
        else:
            infos = await asyncio.wait_for(asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM),
                                           GUARD_DNS_TIMEOUT)
            addresses = {info[4][0] for info in infos}
    except asyncio.TimeoutError:
        raise GuardError(f"Could not resolve `{host}` in time.")
    except socket.gaierror as e:
        # Only "no such name" and "name without address records" count as unresolved. A timeout, SERVFAIL
        # (EAI_AGAIN, EAI_FAIL) or any other failure says nothing about where the name points: refuse.
        if allow_unresolved and e.errno in _UNRESOLVED_ERRNOS:
            return host
        raise GuardError(f"`{host}` does not resolve here: nothing to measure.")
    except OSError:
        raise GuardError(f"`{host}` could not be checked: nothing to measure.")
    parsed = []
    for address in addresses:
        try:
            parsed.append(ipaddress.ip_address(str(address).split("%", 1)[0]))
        except ValueError:
            raise GuardError("Refused: unusable address in the DNS answer.")
    if not parsed:
        if allow_unresolved:
            return host
        raise GuardError(f"`{host}` does not resolve here: nothing to measure.")
    if not all(is_public_ip(a) for a in parsed):   # every address, not the first one
        raise GuardError("Refused: that name resolves to a private or reserved address.")
    return host


# ---------------------------------------------------------------- parser

@dataclass
class GpingRequest:
    kind: str                      # ping | tcp | http | dns | trace
    host: str                      # host name or IP, no brackets
    port: int | None = None
    scheme: str | None = None      # http | https
    path: str = ""
    query: str = ""
    record: str = "A"
    locations: list = field(default_factory=list)   # magic strings; [] = default mix
    limit: int | None = None       # total probes; None = one per location

    @property
    def location_list(self) -> list:
        return self.locations or list(DEFAULT_LOCATIONS)

    @property
    def probe_count(self) -> int:
        return self.limit if self.limit is not None else len(self.location_list)

    def title(self) -> str:
        if self.kind == "tcp":
            return f"tcp {self.host}:{self.port}"
        if self.kind == "http":
            return f"http {self.scheme}://{self.host}{'' if self.port is None else f':{self.port}'}{self.path}"
        if self.kind == "dns":
            return f"dns {self.record} {self.host}"
        if self.kind == "trace" and self.port is not None:
            return f"trace {self.host}:{self.port}"
        return f"{self.kind} {self.host}"


USAGE = (
    "Usage: `/gping [from <place>[,<place>...]] [limit N] <target>`\n\n"
    "Targets:\n"
    "• `example.com` (ICMP ping)\n"
    "• `example.com:25` (TCP ping to a port)\n"
    "• `https://example.com/` (HTTP HEAD)\n"
    "• `dns example.com [A|AAAA|MX|NS|TXT]` (what the probes' own resolvers answer; default A)\n"
    "• `trace example.com` (MTR); `trace example.com:25` (MTR over TCP to that port)\n\n"
    "A place is a country code, city, ASN or network name: `RU`, `Moscow`, `AS12389`, `Rostelecom`. "
    "Default: RU, DE, NL, US. Example: `/gping from RU gluek.info:25`"
)


def _clean_location(text: str) -> str:
    text = "".join(ch for ch in text if unicodedata.category(ch)[0] != "C").strip()
    if not text or len(text) > LOCATION_MAX_CHARS or not re.match(r"^[\w .+\-]+$", text):
        raise GpingError("A place is a country code, city, ASN (AS12389) or network name, up to 64 characters. "
                         + _QUOTE_HINT)
    return text


_TYPOGRAPHIC_QUOTES = {ord(c): '"' for c in "\u201c\u201d\u201e\u201f\u00ab\u00bb"}
_QUOTE_HINT = 'A place with spaces needs quotes: `from "New York" example.com`.'


def parse_gping(payload: str) -> GpingRequest:
    """`[from <loc>[,<loc>]] [limit N] <target>` -> GpingRequest. Raises GpingError with the usage on bad input."""
    payload = (payload or "").strip()
    if not payload:
        raise GpingError(USAGE)
    payload = payload.translate(_TYPOGRAPHIC_QUOTES)   # phones turn " into “ ”
    try:
        tokens = shlex.split(payload)
    except ValueError:
        tokens = payload.split()
    locations, limit, rest, i = None, None, [], 0
    while i < len(tokens):
        token, low = tokens[i], tokens[i].lower()
        if low == "from" and locations is None:
            i += 1
            if i >= len(tokens):
                raise GpingError("`from` needs a place, e.g. `from RU` or `from DE,NL`.")
            text, i = tokens[i], i + 1
            while i < len(tokens) and (text.endswith(",") or tokens[i].startswith(",")):
                text, i = text + tokens[i], i + 1
            locations = [_clean_location(p) for p in text.split(",") if p.strip()]
            if not locations:
                raise GpingError("`from` needs a place, e.g. `from RU` or `from DE,NL`.")
            if len(locations) > MAX_LOCATIONS:
                raise GpingError(f"At most {MAX_LOCATIONS} places.")
            continue
        if (low == "limit" or low.startswith("limit=")) and limit is None:
            if low.startswith("limit="):
                value = token[6:]
            else:
                i += 1
                value = tokens[i] if i < len(tokens) else ""
            if not value.isdigit() or not 1 <= int(value) <= MAX_PROBES:
                raise GpingError(f"`limit` is a number from 1 to {MAX_PROBES}.")
            limit, i = int(value), i + 1
            continue
        rest.append(token)
        i += 1
    if not rest:
        raise GpingError(USAGE)
    try:
        req = _parse_target(rest)
    except GpingError as e:
        if locations and len(rest) > 1 and str(e) == USAGE:
            raise GpingError(_QUOTE_HINT)
        raise
    req.locations = locations or []
    req.limit = limit
    if limit is not None and limit < len(req.location_list):
        raise GpingError(f"`limit {limit}` is lower than the {len(req.location_list)} places: raise it or name fewer places.")
    return req


def _split_host_port(text: str, what: str) -> tuple[str, int | None]:
    """host, host:port, [v6], [v6]:port -> (host, port or None)."""
    m = re.match(r"^\[([^\]]+)\](?::(\d{1,5}))?$", text)
    if m:
        host, port = m.group(1), m.group(2)
    elif text.count(":") == 1:
        host, _, port = text.partition(":")
    elif text.count(":") > 1:
        host, port = text, None        # bare IPv6 literal
    else:
        host, port = text, None
    if port is not None and (not port.isdigit() or not 1 <= int(port) <= 65535):
        raise GpingError("Port must be between 1 and 65535.")
    if not host or any(c in host for c in "/?#@ "):
        raise GpingError(f"Invalid {what}.")
    return host, int(port) if port is not None else None


def _parse_target(rest: list) -> GpingRequest:
    first = rest[0]
    kind = None
    low = first.lower()
    if low in ("dns", "trace"):
        kind, args = low, rest[1:]
    else:
        m = re.match(r"^(dns|trace):(.+)$", first, re.I)
        if m:
            kind, args = m.group(1).lower(), [m.group(2)] + rest[1:]
    if kind == "dns":
        if not args or len(args) > 2:
            raise GpingError("Usage: `/gping dns <host> [A|AAAA|MX|NS|TXT]`")
        record = (args[1] if len(args) == 2 else "A").upper()
        if record not in DNS_RECORD_TYPES:
            raise GpingError(f"DNS record type: one of {', '.join(DNS_RECORD_TYPES)}.")
        host, port = _split_host_port(args[0], "host name")
        if port is not None:
            raise GpingError("`dns` takes a host name without a port.")
        return GpingRequest("dns", host, record=record)
    if kind == "trace":
        if len(args) != 1:
            raise GpingError("Usage: `/gping trace <host>[:port]`")
        host, port = _split_host_port(args[0], "host name")
        return GpingRequest("trace", host, port=port)
    if len(rest) != 1:
        raise GpingError(USAGE)
    if "://" in first:
        parts = urlsplit(first)
        if parts.scheme.lower() not in ("http", "https"):
            raise GpingError("Only `http://` and `https://` URLs (HEAD request). For mail ports use `host:port`.")
        if parts.username or parts.password or not parts.hostname:
            raise GpingError("No credentials in the URL, and a host is needed.")
        try:
            port = parts.port
        except ValueError:
            raise GpingError("Port must be between 1 and 65535.")
        return GpingRequest("http", parts.hostname, port=port, scheme=parts.scheme.lower(),
                            path=parts.path or "/", query=parts.query)
    host, port = _split_host_port(first, "target")
    return GpingRequest("tcp" if port is not None else "ping", host, port=port)


# ---------------------------------------------------------------- API client

def build_body(req: GpingRequest, host: str) -> dict:
    """The POST /v1/measurements body. `host` is the guarded, normalized target."""
    body = {"target": host}
    if req.limit is not None:
        body["locations"] = [{"magic": p} for p in req.location_list]
        body["limit"] = req.limit
    else:
        body["locations"] = [{"magic": p, "limit": 1} for p in req.location_list]
    if req.kind == "ping":
        body.update(type="ping", timeout=PROBE_TIMEOUT, measurementOptions={"packets": 3})
    elif req.kind == "tcp":
        body.update(type="ping", timeout=PROBE_TIMEOUT,
                    measurementOptions={"protocol": "TCP", "port": req.port, "packets": 3})
    elif req.kind == "http":
        request = {"method": "HEAD", "path": req.path or "/"}
        if req.query:
            request["query"] = req.query
        options = {"request": request, "protocol": "HTTPS" if req.scheme == "https" else "HTTP"}
        if req.port is not None:
            options["port"] = req.port
        body.update(type="http", timeout=PROBE_TIMEOUT, measurementOptions=options)
    elif req.kind == "dns":
        body.update(type="dns", timeout=PROBE_TIMEOUT, measurementOptions={"query": {"type": req.record}})
    else:
        options = {"packets": 3}
        if req.port is not None:
            options.update(protocol="TCP", port=req.port)
        body.update(type="mtr", timeout=MTR_PROBE_TIMEOUT, measurementOptions=options)
    return body


class Client:
    """Thin client; tests replace `request` (the only place that touches the network)."""

    def __init__(self, token: str | None = None, user_agent: str = "deltachat-uptime-bot", *,
                 sleep=asyncio.sleep, clock=time.monotonic):
        self._token = (token if token is not None else os.environ.get("GLOBALPING_TOKEN", "")).strip()
        self._user_agent = user_agent
        self._sleep, self._clock = sleep, clock
        self.creates = 0
        self.polls = 0
        self.remaining = None      # X-RateLimit-Remaining of the last create, if sent
        self._session = None       # one aiohttp session for the create and all polls of a run

    async def aclose(self):
        session, self._session = self._session, None
        if session is not None:
            await session.close()

    @property
    def has_token(self) -> bool:
        return bool(self._token)

    async def request(self, method: str, path: str, json_body=None):
        """-> (status, headers, parsed JSON or None). The token appears only in this header."""
        if self._session is None:
            headers = {"User-Agent": self._user_agent, "Accept": "application/json"}
            if self._token:
                headers["Authorization"] = f"Bearer {self._token}"
            self._session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=20), headers=headers)
        async with self._session.request(method, API_URL + path, json=json_body, allow_redirects=False) as resp:
            try:
                data = await resp.json(content_type=None)
            except Exception:
                data = None
            return resp.status, resp.headers, data

    async def create(self, body: dict) -> tuple[str, int]:
        self.creates += 1
        status, headers, data = await self.request("POST", "/v1/measurements", body)
        if status == 429:
            wait = _int(headers.get("Retry-After")) or _int(headers.get("X-RateLimit-Reset")) or 60
            hint = "" if self.has_token else " Setting `GLOBALPING_TOKEN` (free account) doubles the limit."
            raise RateLimited(f"Globalping rate limit reached (HTTP 429). Try again in about {max(1, wait // 60)} min.{hint}", wait)
        if status in (400, 422):
            message = _api_message(data) or "Globalping rejected the request."
            raise GpingError(f"Globalping: {message}")
        if status in (401, 403):
            raise GpingError("Globalping refused the request (check `GLOBALPING_TOKEN`).")
        if status != 202 or not isinstance(data, dict) or not isinstance(data.get("id"), str) \
                or not re.match(r"^[A-Za-z0-9]{8,40}$", data["id"]):
            raise GpingError(f"Globalping answered with an unexpected status ({status}).")
        self.remaining = _int(headers.get("X-RateLimit-Remaining"))
        return data["id"], _int(data.get("probesCount")) or 0

    async def wait_for(self, measurement_id: str, deadline_s: float):
        """Polls until the measurement is no longer in-progress or the deadline passes. The pause comes after
        each answer (never an interval), at least 1 s, so the 2 GET/s limit is respected. Returns the last
        document (maybe still in progress)."""
        start = self._clock()
        last = None
        n = 0
        while True:
            self.polls += 1
            status, headers, data = await self.request("GET", f"/v1/measurements/{measurement_id}")
            if status == 429:
                pause = float(_int(headers.get("Retry-After")) or 3)
            elif status == 200 and isinstance(data, dict):
                last = data
                if data.get("status") != "in-progress":
                    return data
                pause = POLL_PAUSES[min(n, len(POLL_PAUSES) - 1)]
            elif status == 404:
                raise GpingError("Globalping lost the measurement.")
            else:
                pause = POLL_PAUSES[min(n, len(POLL_PAUSES) - 1)]
            n += 1
            if self._clock() - start + pause > deadline_s:
                return last
            await self._sleep(pause)


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _api_message(data) -> str | None:
    err = data.get("error") if isinstance(data, dict) else None
    msg = err.get("message") if isinstance(err, dict) else None
    return _clean(msg, 160) if isinstance(msg, str) else None


# ---------------------------------------------------------------- formatting

def _clean(value, limit: int = 80) -> str:
    """Text from the API or from a probe's network, made safe for a chat message: no control characters,
    no markdown or link markup, one line, short."""
    text = "".join(" " if unicodedata.category(ch)[0] == "C" else ch for ch in str(value if value is not None else ""))
    text = re.sub(r"[`*_~\[\]<>|]", "", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _flag(country) -> str:
    code = str(country or "").upper()
    if len(code) == 2 and code.isalpha() and code.isascii():
        return "".join(chr(0x1F1E6 + ord(c) - 65) for c in code)
    return "🌐"


def _num(value):
    return f"{value:.0f}" if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _probe_label(probe) -> str:
    probe = probe if isinstance(probe, dict) else {}
    where = _clean(probe.get("country"), 8)
    if probe.get("state"):
        where += f"-{_clean(probe['state'], 8)}"
    if probe.get("city"):
        where += f" {_clean(probe['city'], 40)}"
    asn = probe.get("asn")
    network = _clean(probe.get("network"), 40)
    tail = f"AS{asn} {network}".strip() if isinstance(asn, int) else network
    return f"{_flag(probe.get('country'))} **{where.strip() or 'unknown'}** · {tail}".rstrip(" ·")


def _result_ping(req, result) -> tuple[str, str]:
    stats = result.get("stats") or {}
    rcv, total, loss = stats.get("rcv"), stats.get("total"), stats.get("loss")
    avg = _num(stats.get("avg"))
    if isinstance(rcv, int) and rcv > 0 and avg is not None:
        extra = f" ({rcv}/{total} replies)" if isinstance(total, int) and rcv < total else ""
        return "🟢", f"{avg} ms{extra}"
    kind = f"TCP port {req.port}" if req.kind == "tcp" else "ICMP"
    return "🔴", f"no reply ({kind}, {_clean(loss) if loss is not None else 100}% loss)"


def _result_http(req, result) -> tuple[str, str]:
    code = result.get("statusCode")
    timings = result.get("timings") or {}
    total = _num(timings.get("total"))
    if not isinstance(code, int):
        return "🔴", "no HTTP answer"
    name = _clean(result.get("statusCodeName"), 40)
    icon = "🟢" if 200 <= code < 400 else "🔴"
    return icon, f"{code} {name}".strip() + (f" · {total} ms" if total is not None else "")


def _dns_answers(result) -> list:
    hops = result.get("hops")
    node = hops[-1] if isinstance(hops, list) and hops else result
    answers = node.get("answers") if isinstance(node, dict) else None
    return [a for a in answers if isinstance(a, dict)] if isinstance(answers, list) else []


def _result_dns(req, result) -> tuple[str, str]:
    answers = _dns_answers(result)
    code = _clean(result.get("statusCodeName"), 20)
    resolver = _clean(result.get("resolver"), 40)
    took = _num((result.get("timings") or {}).get("total"))
    suffix = f" · {resolver}" if resolver else ""
    suffix += f" · {took} ms" if took is not None else ""
    if not answers:
        return "🔴", f"{code or 'no answer'}, no records{suffix}"
    values = [_clean(a.get("value"), 60) for a in answers[:4]]
    more = f" +{len(answers) - 4}" if len(answers) > 4 else ""
    return "🟢", ", ".join(values) + more + suffix


def _result_trace(req, result) -> tuple[str, str]:
    hops = [h for h in (result.get("hops") or []) if isinstance(h, dict)]
    if not hops:
        return "🔴", "no hops"
    answered = [(i + 1, h) for i, h in enumerate(hops) if (h.get("stats") or {}).get("rcv", 0) > 0]
    if not answered:
        return "🔴", f"{len(hops)} hops, none answered"
    last_n, last = answered[-1]
    stats = last.get("stats") or {}
    asn = last.get("asn") or []
    where = f"{_clean(last.get('resolvedAddress'), 45)}" + (f" AS{asn[0]}" if asn and isinstance(asn[0], int) else "")
    avg = _num(stats.get("avg"))
    reached = last_n == len(hops)
    text = f"{'reached' if reached else 'stops after hop ' + str(last_n)} ({len(hops)} hops), last reply {where}"
    return ("🟢" if reached else "🔴"), text + (f" · {avg} ms" if avg is not None else "") + \
        (f" · {_clean(stats.get('loss'))}% loss" if stats.get("loss") else "")


_FORMATTERS = {"ping": _result_ping, "tcp": _result_ping, "http": _result_http, "dns": _result_dns, "trace": _result_trace}


def format_reply(req: GpingRequest, doc, *, used: int | None = None, budget: int | None = None,
                 remaining=None) -> str:
    results = [r for r in ((doc or {}).get("results") or []) if isinstance(r, dict)][:REPLY_MAX_PROBES]
    done = sum(1 for r in results if (r.get("result") or {}).get("status") != "in-progress")
    lines = [f"🌍 **Globalping** `{_clean(req.title(), 120)}`"
             + (f" ({done}/{len(results)} probes)" if done < len(results) else f" ({len(results)} probes)"), ""]
    if not results:
        lines.append("⚪ No probe answered.")
    answer_sets = set()
    for item in results:
        result = item.get("result") if isinstance(item.get("result"), dict) else {}
        status = result.get("status")
        if status == "finished":
            icon, text = _FORMATTERS[req.kind](req, result)
            if req.kind == "dns":
                answer_sets.add(tuple(sorted(str(a.get("value")) for a in _dns_answers(result))))
        elif status == "in-progress":
            icon, text = "⚪", "no result yet"
        else:
            icon = "🔴" if status == "failed" else "⚪"
            raw = _clean(result.get("rawOutput"), 90)
            text = (raw or str(status or "no result")) if status == "failed" else _clean(status or "no result", 30)
        lines.append(f"• {_probe_label(item.get('probe'))}: {icon} {text}")
    if req.kind == "dns" and len(answer_sets) > 1:
        lines += ["", "⚠️ The probes got different answers (geo-DNS or a resolver that rewrites them)."]
    footer = []
    if used is not None and budget is not None:
        footer.append(f"budget {used}/{budget} tests this hour")
    if remaining is not None:
        footer.append(f"API: {remaining} left")
    if footer:
        lines += ["", "_" + ", ".join(footer) + "_"]
    return "\n".join(lines)


# ---------------------------------------------------------------- the command

async def run_gping(payload: str, *, client: Client | None = None, resolver=None, budget: Budget | None = None,
                    user_agent: str = "deltachat-uptime-bot") -> str:
    """Parses, guards, spends budget, makes the one measurement and returns the reply text.
    Raises GpingError (the message is for the user)."""
    global _in_flight
    budget = budget or BUDGET
    req = parse_gping(payload)
    # The slot is taken before the guard's DNS lookup, so a burst of commands for slow names cannot start
    # more lookups (each holds an executor thread until the resolver answers) than commands may run.
    if _in_flight >= MAX_IN_FLIGHT:
        raise GpingError("Two /gping measurements are running already: try again in a moment.")
    _in_flight += 1
    client = client or Client(user_agent=user_agent)
    try:
        host = await ensure_public_host(req.host, resolver=resolver, allow_unresolved=req.kind == "dns")
        cost = req.probe_count
        entry = budget.reserve(cost)
        kept = 0
        try:
            measurement_id, probes = await client.create(build_body(req, host))
            kept = min(cost, probes) if probes else cost
            budget.refund(entry, keep=kept)
            timeout = MTR_PROBE_TIMEOUT if req.kind == "trace" else PROBE_TIMEOUT
            doc = await client.wait_for(measurement_id, timeout + RESULT_GRACE)
        except aiohttp.ClientError as e:
            if not kept:
                budget.refund(entry)
            logger.warning("Globalping request failed: %s", type(e).__name__)
            raise GpingError("Could not reach Globalping.")
        except asyncio.TimeoutError:
            if not kept:
                budget.refund(entry)
            raise GpingError("Globalping did not answer in time.")
        except GpingError as e:
            if not kept:
                budget.refund(entry)
            if isinstance(e, RateLimited):
                budget.block_for(e.wait)   # the next command does not even try until the API said it is over
            raise
        if not isinstance(doc, dict):
            raise GpingError("Globalping gave no result in time.")
        return format_reply(req, doc, used=budget.used(), budget=hourly_budget(), remaining=client.remaining)
    finally:
        _in_flight -= 1
        await client.aclose()
