"""Sources: bound Bouncer clients that ask this node for relay verdicts (3.3.0).

Pure functions for the `[UPTIME_SRC_*]` protocol, so that bot.py only holds the dispatch branch and the
glue: frame parsing, request validation, the mapping of a relay host to monitors, the verdict composed
from stored monitor state, the response (size capped) and the in-memory limiter.

A request is answered from existing monitors only. Nothing in here touches the database, the Delta Chat
core or the network: the caller reads the monitors in ONE query and applies the share scope ONCE.
"""

import collections
import json
import re
import threading
import time

PROTO_VERSION = 1
MARK = "UPTIME_SRC_"
KINDS = ("HELLO", "HELLO_ACK", "VERDICT_REQ", "VERDICT_RESP")
CAPS = ["verdict1"]  # no "crosscheck": a request is answered from monitors, nothing is probed

MAX_FRAME_BYTES = 8 * 1024        # every frame a source sends; checked before json.loads
MAX_RESP_BYTES = 128 * 1024       # the client drops a larger response
SHRINK_RESP_BYTES = 100 * 1024    # past this the regions are dropped, the verdicts stay
MAX_HOSTS = 50
MAX_CHECKS = 3
MAX_REGIONS = 9
MAX_REGION_ERROR = 60
MAX_NODE_NAME = 40
TS_WINDOW = 300                   # accepted clock difference to the sender, seconds
MAX_ANSWER_TTL = 300              # an answer is never held in the outbox longer than this

REQUESTS_PER_HOUR = 12
# Spikes are bounded by FRAMES_PER_MINUTE per chat and by the 12 an hour; there is no separate burst rule.
RATE_LIMITED_REPLIES_PER_HOUR = 3
STALE_REPLY_INTERVAL = 600
SEEN_TTL = 600                    # req_id memory; covers the 120 s deadline plus mail delay
SEEN_MAX = 32                     # cached answers kept (each up to 128 KB)
REPLAY_GAP = 5.0                  # a cached answer is re-sent at most every 5 s ...
REPLAYS_PER_MINUTE = 6            # ... and, over all request ids of a source, 6 a minute
FRAMES_PER_MINUTE = 30            # per source chat, before anything is verified
HELLO_VERIFICATIONS_PER_MINUTE = 30  # key lookups for chats that are no source yet, in total
UNBOUND_FRAMES_PER_MINUTE = 6     # per chat that is no source
REPLAYS_PER_HOUR = 20             # per source over all request ids
STATE_MAX_KEYS = 256

_HOST_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_REQ_ID_RE = re.compile(r"[0-9a-f]{16,64}")
_PLAIN_RE = re.compile(r"[^A-Za-z0-9 ._:()-]")
_FRAME_START = re.compile(r"\[" + MARK + r"([A-Z_]{1,24})\]")

# The checks a source may ask for: id -> candidate monitors in order, each (monitor type, target template).
# The first candidate that has a usable monitor answers; peers are never asked (no cross-check).
CHECKS = {
    "smtp25": (("smtp", "smtp://{h}"),),
    "smtps465": (("smtp", "smtp://{h}:465"),),
    "tcp587": (("tcp", "{h}:587"),),
    "imaps993": (("imaps", "imaps://{h}"), ("tcp", "{h}:993")),
    "tcp443": (("tcp", "{h}:443"),),
}
# What the safety check (blocked names and suffixes) is run on, once per host
SAFETY_PROBE = ("{h}:443", "tcp")
VERDICT_ORDER = ("down", "degraded", "up")  # a host is as bad as its worst answered check


def frame(kind: str, payload: dict) -> str:
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    return f"[{MARK}{kind}]\n{body}\n[/{MARK}{kind}]"


def has_marker(text) -> bool:
    """The cheap test every incoming message pays for."""
    return isinstance(text, str) and ("[" + MARK) in text


def frame_kind(text) -> str | None:
    """The kind of a `[UPTIME_SRC_<KIND>]` start tag at the very START of the text, or None. Text that only
    contains the marker (an error string or a URL inside a peer frame) is not a source frame."""
    match = _FRAME_START.match(text) if isinstance(text, str) else None
    return match.group(1) if match else None


def extract_frame(text):
    """(kind, payload text) of the first complete `[UPTIME_SRC_<KIND>]` block, or None.

    The size has been checked by the caller (frame_too_big) before this and before any json.loads."""
    if not isinstance(text, str):
        return None
    start = _FRAME_START.search(text)
    if start is None:
        return None
    kind = start.group(1)
    close = f"[/{MARK}{kind}]"
    end = text.find(close, start.end())
    if end < 0:
        return None
    return kind, text[start.end():end].strip()


def frame_too_big(text: str) -> bool:
    return len(text) > MAX_FRAME_BYTES or len(text.encode("utf-8", "replace")) > MAX_FRAME_BYTES


def plain(value, limit: int) -> str:
    """Untrusted-looking text reduced to what the client keeps anyway."""
    return " ".join(_PLAIN_RE.sub("", str(value or "")).split())[:limit]


def valid_host(host) -> bool:
    """A relay domain the protocol accepts: lowercase LDH labels, at least one dot, at most 253 characters,
    no IP literal, no port, no scheme."""
    if not isinstance(host, str) or not 3 <= len(host) <= 253 or host != host.lower():
        return False
    if not _HOST_RE.fullmatch(host):
        return False
    return not host.rsplit(".", 1)[1].isdigit()  # an all-digit last label is an IPv4 literal


def _int(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


# --------------------------------------------------------------------------
# request
# --------------------------------------------------------------------------


class Request:
    __slots__ = ("req_id", "ts", "answer_by", "kind", "hosts", "checks")

    def __init__(self, req_id, ts, answer_by, kind, hosts, checks):
        self.req_id, self.ts, self.answer_by, self.kind, self.hosts, self.checks = req_id, ts, answer_by, kind, hosts, checks


def parse_request(obj):
    """(Request, None) for a well-formed VERDICT_REQ, else (None, (error, extra)). `error` None means
    "do not answer": the request has no usable req_id to answer to. Unknown fields (also `crosscheck`
    and `local`) are ignored; nothing in them is used."""
    if not isinstance(obj, dict):
        return None, (None, {})
    req_id = obj.get("req_id")
    if not isinstance(req_id, str) or not _REQ_ID_RE.fullmatch(req_id):
        return None, (None, {})
    if obj.get("v") != PROTO_VERSION:
        return None, ("unsupported_version", {"max_v": PROTO_VERSION, "req_id": req_id})
    extra = {"req_id": req_id}
    hosts = obj.get("hosts")
    if not isinstance(hosts, list) or not hosts:
        return None, ("bad_request", extra)
    if len(hosts) > MAX_HOSTS:
        return None, ("too_many_hosts", {**extra, "max": MAX_HOSTS})
    checks = obj.get("checks")
    if not isinstance(checks, list) or not 1 <= len(checks) <= MAX_CHECKS or not all(isinstance(c, str) for c in checks):
        return None, ("bad_request", extra)
    ts, answer_by = _int(obj.get("ts")), _int(obj.get("answer_by"))
    if ts is None or answer_by is None or obj.get("kind") not in ("cmping", "cmcall"):
        return None, ("bad_request", extra)
    # an element that is no string is refused by position, not guessed at
    hosts = [h if isinstance(h, str) else "" for h in hosts]
    return Request(req_id, ts, answer_by, obj["kind"], hosts, list(dict.fromkeys(checks))), None


def stale(req: Request, now: float) -> bool:
    return abs(now - req.ts) > TS_WINDOW or now > req.answer_by


# --------------------------------------------------------------------------
# mapping and verdicts
# --------------------------------------------------------------------------


def plan_request(req: Request, safe) -> tuple[list[dict], set]:
    """Per host: the candidate monitors of each requested check, and every url to read, in total.

    `safe(host)` is the caller's offline target safety test (blocked names and suffixes). A host that
    fails the format or that test is refused and costs nothing further. No I/O."""
    plans, urls = [], set()
    for host in req.hosts:
        refused = not (valid_host(host) and safe(host))
        # what is echoed for a refused host is plain text of at most 253 characters
        plan = {"host": plain(host, 253) if refused else host, "refused": refused, "checks": [],
                "unsupported": any(c not in CHECKS for c in req.checks)}
        if not refused:
            for check_id in req.checks:
                if check_id not in CHECKS:
                    continue  # never echoed: the note says it
                candidates = [(t, tpl.format(h=host)) for t, tpl in CHECKS.get(check_id, ())]
                plan["checks"].append((check_id, candidates))
                urls.update(u for _, u in candidates)
        plans.append(plan)
    return plans, urls


def _regions(votes, limit=MAX_REGIONS) -> list:
    """[node, status, latency_ms|null, error|null] per vote, local node first, at most `limit`."""
    out = []
    for v in sorted((v for v in votes if isinstance(v, dict)), key=lambda v: not v.get("local")):
        status = v.get("status") if v.get("status") in ("up", "degraded", "down") else "unknown"
        latency = v.get("latency_ms")
        latency = latency if isinstance(latency, int) and not isinstance(latency, bool) and latency >= 0 else None
        err = plain(v.get("error"), MAX_REGION_ERROR) if status != "up" else ""
        out.append([plain(v.get("node"), MAX_NODE_NAME) or "Node", status, latency, err or None])
        if len(out) >= limit:
            break
    return out


FAIL_LIMIT_CAP = 300  # seconds: the longest a row whose local check fails may be old, for a short interval


def failing_limit(interval: int, extra: float) -> int:
    """How old an up answer may be for a monitor that the quorum overrules (alert_state up) while its own latest
    local check fails: only such a monitor retries, and a monitor in alert (degraded, down) does not. A failing check
    lasts longer than a healthy one (retries, timeouts, the vote), so the next stored result comes `interval + extra`
    seconds after the last. The limit is that, but at least 2 * interval + 60, at most FAIL_LIMIT_CAP, and never
    more than a 300 s monitor gets anyway (660 s)."""
    base = 2 * interval + 60
    return int(min(max(base, interval + extra), max(base, FAIL_LIMIT_CAP)))


def _usable_row(row: dict, now: float, interval_of=None, failed_window=None) -> str | None:
    """None when the monitor can answer, else why not: "maintenance" or "stale" (also unchecked, paused)."""
    if (row.get("maintenance_until") or 0) > now:
        return "maintenance"
    last = row.get("last_checked")
    if not isinstance(last, int) or row.get("status") in (None, "paused", "unknown"):
        return "stale"
    interval = row.get("interval") if isinstance(row.get("interval"), int) and row["interval"] > 0 else 60
    if interval_of is not None and (row.get("alert_state") or "up") == "down":
        # The down backoff, for a monitor that is down by quorum: a stale "down" is fail-safe. Never for "up" or
        # "degraded": a relay that is only locally down for days is checked less often, and its old "up by
        # quorum" must not stand in for a fresh one.
        interval = interval_of(row, interval, now)
    limit = 2 * interval + 60
    if failed_window is not None and (row.get("alert_state") or "up") == "up" and _locally_failed(row):
        limit = failing_limit(interval, failed_window(row.get("type")))
    return "stale" if now - last > limit else None


def _voting(votes) -> int:
    """Entries that count as a voter: up, degraded or down (a masked "unstable" or an unanswered vote does not)."""
    return sum(1 for v in votes if isinstance(v, dict) and v.get("status") in ("up", "degraded", "down"))


def _locally_failed(row: dict) -> bool:
    """This node's own latest measurement of the target failed and is as fresh as the monitor row (it was written
    by the same check), so the stored votes belong to that failing check. (3.3.2)"""
    return (row.get("local_status") in ("down", "degraded") and isinstance(row.get("local_checked"), int)
            and isinstance(row.get("last_checked"), int) and row["local_checked"] >= row["last_checked"] - 1)


def monitor_answer(row: dict, node_name: str, now: float, fail_votes: bool = False, vote_seen=None) -> dict | None:
    """What one monitor says: its stored quorum state, not a recomputation (7.2).

    last_votes has no timestamp and is only rewritten while a monitor is not healthy or while this node's own
    check of it fails (the quorum overrules it, or the node is masked as unstable), so it is read when status or
    alert_state is not "up" or, with `fail_votes` (3.3.2), when the local measurement failed; otherwise a healthy
    monitor is one local vote. With `fail_votes`, an up or degraded verdict needs two or more voters in
    last_votes when they are read; otherwise there is no answer (None): never a single local vote that
    contradicts the verdict. `vote_seen(row)` says whether this process has run a vote for the monitor's target:
    a monitor in partial outage (alert_state degraded) keeps the votes of the last process until then (a restart),
    and its fresh `last_checked` would make them look current, so it has no answer until the first vote ran."""
    status, alert = row.get("status"), row.get("alert_state") or "up"
    if alert not in ("up", "degraded", "down"):
        alert = "up"
    verdict = alert
    votes = []
    from_votes = status != "up" or alert != "up" or (fail_votes and _locally_failed(row))
    if from_votes:
        try:
            votes = json.loads(row["last_votes"]) if row.get("last_votes") else []
        except (TypeError, ValueError):
            votes = []
        if not isinstance(votes, list):
            votes = []
        if fail_votes and verdict != "down" and _voting(votes) < 2:
            return None
        if fail_votes and verdict != "down" and alert != "up" and vote_seen is not None and not vote_seen(row):
            return None
    local_only = not votes
    if local_only:
        latency = row.get("last_latency_ms")
        votes = [{"node": node_name, "status": "up" if status == "up" else "down", "latency_ms": latency,
                  "local": True}]
    regions = _regions(votes)
    voters = _voting(votes)
    return {"verdict": verdict, "age": max(0, int(now - row["last_checked"])), "regions": regions,
            "voters": 1 if local_only else voters}


def _alert_rank(row: dict) -> int:
    return {"down": 2, "degraded": 1}.get(row.get("alert_state") or "up", 0)


def _pick(rows: list, node_name: str, now: float, fail_votes: bool = False, vote_seen=None) -> dict | None:
    """Several usable monitors of one target: the worst alert_state answers (down > degraded > up), the
    freshest of those if they tie; the age is that row's own. With `fail_votes` a row without an answer (no
    votes to stand behind it) is left out."""
    answers = [(r, monitor_answer(r, node_name, now, fail_votes, vote_seen)) for r in rows]
    answers = [(r, a) for r, a in answers if a is not None]
    if not answers:
        return None
    return max(answers, key=lambda ra: (_alert_rank(ra[0]), ra[0].get("last_checked") or 0))[1]


def compose(plans: list[dict], rows: list[dict], node_name: str, now: float, interval_of=None,
            fail_votes: bool = False, failed_window=None, vote_seen=None) -> list[dict]:
    """One result per planned host, in order. `rows` are the monitors read in one query, already
    reduced to the share scope. Pure: no query per host or per check. `interval_of(row, interval, now)`
    gives the interval a monitor is really checked at (the down backoff)."""
    by_target = collections.defaultdict(list)
    for row in rows:
        by_target[(row.get("type"), str(row.get("url") or "").lower())].append(row)
    results = []
    for plan in plans:
        host = plan["host"]
        if plan["refused"]:
            results.append({"host": host, "verdict": "refused", "basis": "none", "voters": 0, "age": 0,
                            "checks": [], "note": "bad_target"})
            continue
        checks, answered, maintenance = [], [], False
        for check_id, candidates in plan["checks"]:
            answer = None
            for mtype, url in candidates:
                usable = []
                for row in by_target.get((mtype, url.lower()), ()):
                    why = _usable_row(row, now, interval_of, failed_window if fail_votes else None)
                    maintenance = maintenance or why == "maintenance"
                    if why is None:
                        usable.append(row)
                if usable:
                    answer = _pick(usable, node_name, now, fail_votes, vote_seen)
                    if answer is not None:
                        break
            if answer is None:
                checks.append({"id": check_id, "verdict": "unknown", "basis": "none", "age": 0, "regions": []})
            else:
                answered.append(answer)
                checks.append({"id": check_id, "verdict": answer["verdict"], "basis": "monitor",
                               "age": answer["age"], "regions": answer["regions"]})
        verdict = next((v for v in VERDICT_ORDER if any(a["verdict"] == v for a in answered)), "unknown")
        result = {"host": host, "verdict": verdict, "basis": "monitor" if answered else "none",
                  "voters": max((a["voters"] for a in answered if a["verdict"] == verdict), default=0),
                  "age": max((a["age"] for a in answered), default=0), "checks": checks}
        if plan["unsupported"]:
            result["note"] = "unsupported_check"
        elif not answered:
            result["note"] = "maintenance" if maintenance else "no_data"
        results.append(result)
    return results


def ok_response(req_id: str, results: list, node_name: str, version: str, now: float) -> str:
    """The VERDICT_RESP frame, at most MAX_RESP_BYTES: regions go first when it gets large."""
    payload = {"v": PROTO_VERSION, "req_id": req_id, "ts": int(now), "status": "ok",
               "node_name": plain(node_name, MAX_NODE_NAME) or "Node", "version": version, "caps": list(CAPS),
               "results": results}
    text = frame("VERDICT_RESP", payload)
    if len(text.encode("utf-8")) > SHRINK_RESP_BYTES:
        for result in results:
            for check in result.get("checks", ()):
                check["regions"] = []
        text = frame("VERDICT_RESP", payload)
    if len(text.encode("utf-8")) > MAX_RESP_BYTES:  # cannot happen at 50 hosts x 3 checks; never send it anyway
        return error_response(req_id, "busy", node_name, version, now)
    return text


def error_response(req_id: str, error: str, node_name: str, version: str, now: float, extra: dict | None = None) -> str:
    payload = {"v": PROTO_VERSION, "req_id": req_id, "ts": int(now), "status": "error", "error": error,
               "node_name": plain(node_name, MAX_NODE_NAME) or "Node", "version": version, "caps": list(CAPS)}
    payload.update({k: v for k, v in (extra or {}).items() if k != "req_id"})
    return frame("VERDICT_RESP", payload)


def hello_ack(node_name: str, version: str, now: float) -> str:
    return frame("HELLO_ACK", {"v": PROTO_VERSION, "node_name": plain(node_name, MAX_NODE_NAME) or "Node",
                               "version": version, "caps": list(CAPS), "ts": int(now)})


# --------------------------------------------------------------------------
# limits, all in memory and bounded
# --------------------------------------------------------------------------


class SourceLimiter:
    """Request windows, answered request ids and flood guards. Keys are bound sources (at most a few) or
    chat ids, so memory stays small; every container is trimmed on use."""

    def __init__(self, clock=time.monotonic, wall=time.time):
        self.clock, self.wall = clock, wall
        self.lock = threading.Lock()
        self.requests = {}      # fp -> deque of accepted request times
        self.limited = {}       # fp -> deque of "rate_limited" reply times
        self.stale_at = {}      # fp -> when the last "stale" reply went out
        self.replays = {}       # fp -> times of re-sent answers (all request ids together)
        self.acked = {}         # fp -> when a repeated HELLO was last answered
        self.last_request = {}  # fp -> wall time of the last accepted request
        self.seen = collections.OrderedDict()  # (fp, req_id) -> [accepted_at, response text | None, last_replay]
        self.frames = collections.OrderedDict()  # chat_id -> deque of frame times
        self.hellos = collections.deque()  # times of frames from chats that are not sources
        self.warned = {}        # key -> when it was last logged

    def forget(self, fp: str):
        with self.lock:
            for table in (self.requests, self.limited, self.stale_at, self.acked, self.last_request, self.replays):
                table.pop(fp, None)
            for key in [k for k in self.seen if k[0] == fp]:
                del self.seen[key]

    def allow_chat(self, chat_id: int, limit: int = FRAMES_PER_MINUTE) -> bool:
        """Per-chat flood guard, before any RPC. A chat that is no source gets a smaller budget."""
        with self.lock:
            now = self.clock()
            times = self.frames.pop(chat_id, collections.deque())
            while times and times[0] <= now - 60:
                times.popleft()
            ok = len(times) < limit
            if ok:
                times.append(now)
            self.frames[chat_id] = times
            while len(self.frames) > STATE_MAX_KEYS:
                self.frames.popitem(last=False)
            return ok

    def allow_unbound(self) -> bool:
        """The global budget for key lookups of chats that are no source yet. Taken only by frames that are
        encrypted, in a 1:1 chat and inside their own chat budget, so junk cannot use it up cheaply."""
        with self.lock:
            now = self.clock()
            while self.hellos and self.hellos[0] <= now - 60:
                self.hellos.popleft()
            if len(self.hellos) >= HELLO_VERIFICATIONS_PER_MINUTE:
                return False
            self.hellos.append(now)
            return True

    def warn_once(self, key, interval=600) -> bool:
        """True the first time per `interval`, for log lines about senders that cannot be answered."""
        with self.lock:
            now = self.clock()
            if len(self.warned) > STATE_MAX_KEYS:
                self.warned = {k: t for k, t in self.warned.items() if t > now - interval}
            last = self.warned.get(key)
            if last is not None and now - last < interval:
                return False
            self.warned[key] = now
            return True

    def _trim_seen(self, now):
        while self.seen:
            key, entry = next(iter(self.seen.items()))
            if entry[0] <= now - SEEN_TTL or len(self.seen) > SEEN_MAX:
                self.seen.popitem(last=False)
            else:
                break

    def replay(self, fp: str, req_id: str):
        """None for a request id not seen; else ("drop", None) or ("resend", text): an id seen in the
        last SEEN_TTL does no new work, and its cached answer goes out at most every REPLAY_GAP seconds;
        a source has one budget for all its ids: REPLAYS_PER_MINUTE a minute and REPLAYS_PER_HOUR an hour."""
        with self.lock:
            now = self.clock()
            self._trim_seen(now)
            entry = self.seen.get((fp, req_id))
            if entry is None:
                return None
            if entry[1] is None or now - entry[2] < REPLAY_GAP:
                return "drop", None
            times = self.replays.setdefault(fp, collections.deque())
            while times and times[0] <= now - 3600:
                times.popleft()
            if len(times) >= REPLAYS_PER_HOUR or sum(1 for t in times if t > now - 60) >= REPLAYS_PER_MINUTE:
                return "drop", None
            times.append(now)
            entry[2] = now
            return "resend", entry[1]

    def admit(self, fp: str):
        """Counts a new request against the windows. "ok", or "rate_limited" with its retry_after."""
        with self.lock:
            now = self.clock()
            times = self.requests.setdefault(fp, collections.deque())
            while times and times[0] <= now - 3600:
                times.popleft()
            if len(times) >= REQUESTS_PER_HOUR:
                return "rate_limited", max(1, int(times[0] + 3600 - now) + 1)
            times.append(now)
            self.last_request[fp] = self.wall()
            return "ok", 0

    def last_request_at(self, fp: str):
        with self.lock:
            return self.last_request.get(fp)

    def may_ack(self, fp: str, gap: float) -> bool:
        with self.lock:
            now = self.clock()
            last = self.acked.get(fp)
            if last is not None and now - last < gap:
                return False
            self.acked[fp] = now
            return True

    def remember(self, fp: str, req_id: str, text: str | None):
        with self.lock:
            now = self.clock()
            self._trim_seen(now)
            self.seen[(fp, req_id)] = [now, text, now]
            self.seen.move_to_end((fp, req_id))
            self._trim_seen(now)

    def set_response(self, fp: str, req_id: str, text: str):
        with self.lock:
            entry = self.seen.get((fp, req_id))
            if entry is not None:
                entry[1] = text

    def may_reply_limited(self, fp: str) -> bool:
        """A "rate_limited" answer is itself limited, so that a flood cannot be turned into mail."""
        with self.lock:
            now = self.clock()
            times = self.limited.setdefault(fp, collections.deque())
            while times and times[0] <= now - 3600:
                times.popleft()
            if len(times) >= RATE_LIMITED_REPLIES_PER_HOUR:
                return False
            times.append(now)
            return True

    def may_reply_stale(self, fp: str) -> bool:
        with self.lock:
            now = self.clock()
            last = self.stale_at.get(fp)
            if last is not None and now - last < STALE_REPLY_INTERVAL:
                return False
            self.stale_at[fp] = now
            return True

    def requests_last_hour(self, fp: str) -> int:
        with self.lock:
            now = self.clock()
            return sum(1 for t in self.requests.get(fp, ()) if t > now - 3600)
