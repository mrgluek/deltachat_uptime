"""Sources (3.3.0) load gate: a request is bounded in connections, core calls, probes and peer mail, however many
monitors exist and hosts are asked about. Each bound is also checked against a naive per-host twin, which must
break it: a bound that the naive version passes proves nothing."""
import contextlib
import json
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from source_helpers import SRC_FP, SourceFixture, put_monitor, req_payload, source_text, vote

import bot
import database
import sources

CHATS = list(range(100, 120))          # 20 chats hold the relay monitors
RELAYS = 150
ROWS_FILLER = 600                       # other monitors: 1,000+ rows in total


class Meter:
    """Counts what a request costs: reader connections and writer transactions on the database, calls into
    the core, probes, peer mail."""

    def __init__(self, core):
        self.core, self.reads, self.writes = core, 0, 0
        self.probe = Mock(name="probe")
        self.peer_mail = Mock(name="peer_mail")

    def __enter__(self):
        self.stack = contextlib.ExitStack()
        real_connect, real_writer = database._connect, database._writer_transaction

        def connect(*a, **k):
            self.reads += 1
            return real_connect(*a, **k)

        def writer(*a, **k):
            self.writes += 1
            return real_writer(*a, **k)

        for target, name, value in ((database, "_connect", connect), (database, "_writer_transaction", writer),
                                    (bot, "run_single_check", self.probe), (bot, "peer_send", self.peer_mail),
                                    (bot, "_flush_cross_checks", self.peer_mail),
                                    (bot, "request_peer_cross_checks_batched", self.peer_mail)):
            self.stack.enter_context(patch.object(target, name, value))
        self.before = len(self.core.calls)
        return self

    def __exit__(self, *exc):
        self.stack.close()

    @property
    def core_calls(self):
        return len(self.core.calls) - self.before

    @property
    def chat_calls(self):
        return self.core.calls[self.before:].count("get_chat_contacts")


def naive_answer(bot_, accid, req, node_name, now):
    """What a per-item implementation does: a monitor query and a share filter for every host and check, a
    local probe for what has no monitor (the cross-check of the design, section 7.3), uncapped regions."""
    results = []
    for host in req.hosts:
        rows = []
        for check_id in req.checks:
            for _mtype, template in sources.CHECKS.get(check_id, ()):
                found, settings = database.get_source_monitors([template.format(h=host)], ("peer_share_scope", "admin_chat_id"))
                rows += bot._filter_peer_shareable_resources(
                    bot_, accid, found, scope=database.peer_share_scope_from(settings.get("peer_share_scope")),
                    admin_chat=settings.get("admin_chat_id"))
                database.get_local_node_name()
        plans, _ = sources.plan_request(sources.Request(req.req_id, req.ts, req.answer_by, req.kind, [host], req.checks),
                                        bot._source_host_safe)
        if not rows and not plans[0]["refused"]:
            bot.run_single_check({"url": f"{host}:993", "type": "tcp"})
        results += sources.compose(plans, rows, node_name, now)
    payload = {"v": 1, "req_id": req.req_id, "ts": int(now), "status": "ok", "node_name": node_name,
               "version": bot.VERSION, "caps": sources.CAPS, "results": results}
    return sources.frame("VERDICT_RESP", payload)


class ScaleBase(SourceFixture):
    def setUp(self):
        self.setup_sources()
        self.bind_source()
        database.set_peer_share_scope("admin")
        database.set_config("admin_chat_id", "100")
        self.enterContext(patch.object(bot, "_admin_contact_id", return_value=99))
        self.enterContext(patch.object(bot, "_ADMIN_CHAT_MEMBERSHIP_TTL", 0))  # every filter call asks the core
        for chat in CHATS:
            self.core.members[chat] = [99]
        votes = [vote(f"Probe-Node-Number-{i}", "down", 90, "Timeout " + "e" * 52, local=i == 0) for i in range(9)]
        for i in range(RELAYS):
            host, chat = f"relay{i}.example.org", CHATS[i % len(CHATS)]
            put_monitor(chat, f"{host}:993", "tcp", status="down", alert="down", votes=votes)
            put_monitor(chat, f"smtp://{host}:465", "smtp", status="down", alert="down", votes=votes)
            put_monitor(chat, f"{host}:587", "tcp", status="down", alert="down", votes=votes)
        for i in range(ROWS_FILLER):
            put_monitor(CHATS[i % len(CHATS)], f"https://filler{i}.example.org/", "http")
        self.assertGreaterEqual(len(database.get_all_resources()), 1000)
        self.hosts = [f"relay{i}.example.org" for i in range(50)]
        self.checks = ("imaps993", "smtps465", "tcp587")
        self.node = database.get_local_node_name()

    def request(self, hosts=None, checks=None, **kw):
        payload = req_payload(hosts or self.hosts, checks or self.checks, **kw)
        ok, err = sources.parse_request(payload)
        return payload, ok


class TestRequestCost(ScaleBase, unittest.TestCase):
    BOUNDS = {  # name: (metric, limit)
        "reader connections": (lambda m, size: m.reads, 1),
        "database connections and transactions": (lambda m, size: m.reads + m.writes, 2),
        "core calls per distinct chat": (lambda m, size: m.core_calls, len(CHATS)),
        "chat membership calls": (lambda m, size: m.chat_calls, len(CHATS)),
        "probes": (lambda m, size: m.probe.call_count, 0),
        "peer sends": (lambda m, size: m.peer_mail.call_count, 0),
        "response bytes": (lambda m, size: size, sources.MAX_RESP_BYTES),
    }

    def measure(self, answer):
        _, req = self.request()
        bot._admin_chat_membership_cache.clear()
        with Meter(self.core) as meter:
            text = answer(self.client, 1, req, self.node, time.time())
        return meter, len(text.encode())

    def test_one_request_with_1000_monitors_50_hosts_3_checks_is_bounded(self):
        meter, size = self.measure(bot._answer_source_request)
        for name, (metric, limit) in self.BOUNDS.items():
            self.assertLessEqual(metric(meter, size), limit, name)
        # and really answered: 150 monitors matched, all of them down
        text = bot._answer_source_request(self.client, 1, self.request()[1], self.node, time.time())
        results = json.loads(sources.extract_frame(text)[1])["results"]
        self.assertEqual([r["host"] for r in results], self.hosts)
        self.assertTrue(all(r["verdict"] == "down" and len(r["checks"]) == 3 for r in results))

    def test_the_naive_per_item_twin_breaks_every_bound(self):
        meter, size = self.measure(naive_answer)
        # no probe-bound case here: every host has monitors; the probe bound has its own test below
        for name, (metric, limit) in self.BOUNDS.items():
            if name in ("probes", "peer sends"):
                continue
            self.assertGreater(metric(meter, size), limit, f"naive twin passed the bound: {name}")

    def test_a_host_with_no_monitor_costs_no_probe_and_no_peer_mail(self):
        hosts = [f"unmonitored{i}.example.org" for i in range(50)]
        _, req = self.request(hosts)
        with Meter(self.core) as meter:
            text = bot._answer_source_request(self.client, 1, req, self.node, time.time())
        self.assertEqual((meter.probe.call_count, meter.peer_mail.call_count), (0, 0))
        results = json.loads(sources.extract_frame(text)[1])["results"]
        self.assertTrue(all((r["verdict"], r["basis"], r["note"]) == ("unknown", "none", "no_data") for r in results))
        with Meter(self.core) as naive:
            naive_answer(self.client, 1, req, self.node, time.time())
        self.assertGreater(naive.probe.call_count, 0)  # the design's cross-check would have probed

    def test_the_whole_request_through_the_dispatcher_adds_only_verification_to_the_core_calls(self):
        text = source_text("VERDICT_REQ", req_payload(self.hosts, self.checks))
        bot._admin_chat_membership_cache.clear()
        msg = self.message(text)
        self.core.calls.clear()
        with Meter(self.core) as meter:
            self.deliver(msg)
        # verification (encryption info) + at most one membership call per distinct chat + the one reply mail
        extra = [c for c in self.core.calls if c not in ("get_chat_contacts", "get_message")]
        self.assertLessEqual(len(extra), 3)
        self.assertIn("get_contact_encryption_info", extra)
        self.assertLessEqual(meter.reads + meter.writes, 2)
        self.assertEqual(self.core.calls.count("send_msg"), 1)
        self.assertEqual((meter.probe.call_count, meter.peer_mail.call_count), (0, 0))

    def test_a_request_with_only_invalid_hosts_does_zero_work(self):
        hosts = ["10.0.0.1", "relay.example.org:22", "http://x.example.org", "localhost", "169.254.169.254"] * 10
        _, req = self.request(hosts, ("imaps993",))
        with Meter(self.core) as meter:
            text = bot._answer_source_request(self.client, 1, req, self.node, time.time())
        self.assertEqual((meter.reads, meter.writes, meter.core_calls, meter.probe.call_count), (0, 0, 0, 0))
        self.assertTrue(all(r["verdict"] == "refused" for r in json.loads(sources.extract_frame(text)[1])["results"]))
        with Meter(self.core) as naive:  # a per-item twin that looks first and judges later
            for host in hosts:
                database.get_source_monitors([f"{host}:993"], ("peer_share_scope",))
        self.assertGreater(naive.reads, 0)


class TestLimitsAtScale(ScaleBase, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.now = [time.time()]
        clock = lambda: self.now[0]  # noqa: E731
        self.enterContext(patch.object(bot, "_source_limiter", sources.SourceLimiter(clock=clock, wall=clock)))
        self.enterContext(patch.object(bot, "time", SimpleNamespace(
            time=clock, monotonic=clock, sleep=time.sleep, strftime=time.strftime, gmtime=time.gmtime)))

    def send(self, req_id, hosts=None):
        payload = req_payload(hosts or self.hosts[:5], self.checks, req_id=req_id, now=self.now[0])
        self.deliver(self.message(source_text("VERDICT_REQ", payload)))

    def statuses(self):
        return [(r["status"], r.get("error")) for r in self.responses()]

    def test_thirteen_requests_in_an_hour_the_13th_is_rate_limited_and_does_no_monitor_work(self):
        for i in range(12):
            self.send(f"{i:024x}")
            self.now[0] += 120
        with Meter(self.core) as meter:
            self.send("f" * 24)
        self.assertEqual(self.statuses()[:12], [("ok", None)] * 12)
        self.assertEqual(self.statuses()[12], ("error", "rate_limited"))
        self.assertEqual((meter.reads, meter.writes, meter.chat_calls), (0, 0, 0))

    def test_the_naive_handler_without_a_limiter_answers_the_13th(self):
        answered = 0
        for i in range(13):
            _, req = self.request(self.hosts[:5], req_id=f"{i:024x}")
            answered += bool(naive_answer(self.client, 1, req, self.node, time.time()))
        self.assertEqual(answered, 13)  # the real handler answers 12

    def test_a_replayed_request_id_does_no_new_work(self):
        self.send("a" * 24)
        text_before = len(self.core.sent)
        with Meter(self.core) as meter:
            for _ in range(3):
                self.send("a" * 24)  # same second: dropped
        self.assertEqual((meter.reads, meter.writes, meter.chat_calls, len(self.core.sent)), (0, 0, 0, text_before))
        with Meter(self.core) as naive:  # without remembering ids every copy is answered from the database
            for _ in range(3):
                _, req = self.request(self.hosts[:5], req_id="a" * 24)
                naive_answer(self.client, 1, req, self.node, time.time())
        self.assertGreater(naive.reads, 0)

    def test_the_memory_of_ids_and_windows_stays_bounded(self):
        for i in range(500):
            self.now[0] += 7
            bot._source_limiter.admit(SRC_FP)
            bot._source_limiter.remember(SRC_FP, f"{i:024x}", "x" * 1000)
        limiter = bot._source_limiter
        self.assertLessEqual(len(limiter.seen), sources.SEEN_MAX)
        self.assertLessEqual(len(limiter.requests[SRC_FP]), sources.REQUESTS_PER_HOUR)
        for chat in range(2000):
            limiter.allow_frame(chat, bound=True)
        self.assertLessEqual(len(limiter.frames), sources.STATE_MAX_KEYS)


if __name__ == "__main__":
    unittest.main()
