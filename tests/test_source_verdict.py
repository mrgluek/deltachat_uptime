"""Sources (3.3.0): VERDICT_REQ answered from existing monitors (mapping, verdicts, limits, response)."""
import json
import time
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from source_helpers import SRC_FP, SourceFixture, put_monitor, req_payload, source_text, vote

import bot
import database
import sources


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class VerdictBase(SourceFixture):
    def setUp(self):
        self.setup_sources()
        self.bind_source()
        database.set_peer_share_scope("all")
        self.node = database.get_local_node_name()
        # these tests compose answers from stored rows; the guard for a restart has its own tests
        self.enterContext(patch.object(bot, "_source_vote_seen", Mock(return_value=True)))
        # nothing may probe or mail a peer while a source is answered
        self.probes = [self.enterContext(patch.object(bot, name, Mock(side_effect=AssertionError(name))))
                       for name in ("run_single_check", "_flush_cross_checks", "peer_send",
                                    "request_peer_cross_checks_batched")]

    def ask(self, hosts, checks=("imaps993", "smtps465"), **kw):
        payload = req_payload(hosts, checks, **kw)
        before = len(self.core.sent)
        self.deliver(self.message(source_text("VERDICT_REQ", payload)))
        new = [json.loads(sources.extract_frame(t)[1]) for _, t in self.core.sent[before:] if sources.frame_kind(t) == "VERDICT_RESP"]
        return payload, (new[0] if new else None)

    def result(self, host="relay.example.org", checks=("imaps993", "smtps465")):
        _, resp = self.ask([host], checks)
        self.assertEqual(resp["status"], "ok")
        return resp["results"][0]


class TestMapping(VerdictBase, unittest.TestCase):
    def test_imaps993_matches_the_imaps_monitor_first_then_tcp_993(self):
        put_monitor(5, "imaps://a.example.org", "imaps", alert="down", status="down",
                    votes=[vote(self.node, "down", error="Timeout", local=True), vote("Node-RU", "down")])
        put_monitor(5, "a.example.org:993", "tcp", alert="up", status="up")
        put_monitor(5, "B.Example.org:993", "tcp")           # stored as typed
        put_monitor(5, "imaps://c.example.org:993", "imaps")  # canonical form has no :993 -> never stored like this
        res = {h: self.result(h, ("imaps993",)) for h in ("a.example.org", "b.example.org")}
        self.assertEqual(res["a.example.org"]["verdict"], "down")          # the imaps monitor, not the tcp one
        self.assertEqual(res["b.example.org"]["verdict"], "up")            # tcp host:993, case-insensitive
        self.assertEqual(res["b.example.org"]["checks"][0]["id"], "imaps993")

    def test_each_check_id_maps_to_its_target(self):
        for url, mtype in (("smtp://r.example.org", "smtp"), ("smtp://r.example.org:465", "smtp"),
                           ("r.example.org:587", "tcp"), ("r.example.org:443", "tcp")):
            put_monitor(5, url, mtype, status="down", alert="down", votes=[vote(self.node, "down", local=True)])
        out = self.result("r.example.org", ("smtp25", "smtps465", "tcp587"))
        self.assertEqual([c["verdict"] for c in out["checks"]], ["down"] * 3)
        out = self.result("r.example.org", ("tcp443", "imaps993"))
        self.assertEqual([(c["id"], c["verdict"]) for c in out["checks"]], [("tcp443", "down"), ("imaps993", "unknown")])

    def test_other_ports_and_types_are_never_matched(self):
        put_monitor(5, "r.example.org:22", "tcp", status="down", alert="down")
        put_monitor(5, "https://r.example.org", "http", status="down", alert="down")
        put_monitor(5, "r.example.org", "ping", status="down", alert="down")
        out = self.result("r.example.org", ("imaps993", "smtps465", "tcp443"))
        self.assertEqual((out["verdict"], out["basis"], out["note"]), ("unknown", "none", "no_data"))

    def test_of_several_monitors_with_the_same_target_the_worst_answers_and_the_freshest_gives_the_age(self):
        put_monitor(5, "r.example.org:993", "tcp", alert="down", status="down", age=50,
                    votes=[vote(self.node, "down", local=True), vote("Node-RU", "down")])
        put_monitor(6, "r.example.org:993", "tcp", alert="up", status="up", age=5)
        res = self.result("r.example.org", ("imaps993",))
        self.assertEqual((res["verdict"], res["voters"]), ("down", 2))
        self.assertEqual(res["checks"][0]["regions"][1][0], "Node-RU")
        self.assertTrue(50 <= res["age"] <= 52)  # the age of the row that gives the verdict, not the freshest
        put_monitor(7, "s.example.org:993", "tcp", alert="degraded", status="up", age=5,
                    votes=[vote(self.node, "down", local=True), vote("A", "up")])
        put_monitor(8, "s.example.org:993", "tcp", alert="up", status="up", age=1)
        self.assertEqual(self.result("s.example.org", ("imaps993",))["verdict"], "degraded")


class TestVerdicts(VerdictBase, unittest.TestCase):
    def check(self, **kw):
        put_monitor(5, "r.example.org:993", "tcp", **kw)
        res = self.result("r.example.org", ("imaps993",))
        return res, res["checks"][0]

    def test_down_and_degraded_use_the_stored_votes(self):
        votes = [vote(self.node, "down", error="Timeout", local=True), vote("Node-RU", "down", error="Refused"),
                 vote("Node-US", "up", 90), vote("Node-X", "unknown")]
        res, chk = self.check(status="down", alert="down", votes=votes)
        self.assertEqual((res["verdict"], res["basis"], res["voters"]), ("down", "monitor", 3))
        self.assertEqual(chk["regions"][0], [self.node, "down", None, "Timeout"])
        self.assertEqual(chk["regions"][2], ["Node-US", "up", 90, None])
        self.assertEqual(chk["regions"][3][1], "unknown")
        self.assertEqual(set(chk), {"id", "verdict", "basis", "age", "regions"})

    def test_degraded(self):
        res, _ = self.check(status="up", alert="degraded", votes=[vote(self.node, "up", 20, local=True), vote("N", "down")])
        self.assertEqual(res["verdict"], "degraded")

    def test_up_by_quorum_while_locally_down(self):
        res, chk = self.check(status="down", alert="up", votes=[vote(self.node, "down", error="Timeout", local=True),
                                                             vote("A", "up", 10), vote("B", "up", 12)])
        self.assertEqual((res["verdict"], res["voters"]), ("up", 3))
        self.assertEqual(chk["regions"][0][1], "down")

    def test_healthy_monitor_is_one_local_vote_and_old_votes_are_not_read(self):
        stale_votes = [vote(self.node, "down", local=True), vote("Old-Incident-Node", "down")]
        res, chk = self.check(status="up", alert="up", votes=stale_votes, latency=33)
        self.assertEqual((res["verdict"], res["voters"]), ("up", 1))
        self.assertEqual(chk["regions"], [[self.node, "up", 33, None]])

    def test_age_is_the_oldest_data_used(self):
        put_monitor(5, "r.example.org:993", "tcp", age=40)
        put_monitor(5, "smtp://r.example.org:465", "smtp", age=70)
        res = self.result("r.example.org")
        self.assertTrue(70 <= res["age"] <= 72)
        self.assertEqual(res["verdict"], "up")

    def test_host_verdict_is_the_worst_answered_check(self):
        put_monitor(5, "r.example.org:993", "tcp")
        put_monitor(5, "smtp://r.example.org:465", "smtp", status="up", alert="degraded",
                    votes=[vote(self.node, "down", local=True), vote("A", "up")])
        self.assertEqual(self.result("r.example.org")["verdict"], "degraded")
        put_monitor(5, "r.example.org:443", "tcp", status="down", alert="down", votes=[vote("A", "down")])
        self.assertEqual(self.result("r.example.org", ("imaps993", "smtps465", "tcp443"))["verdict"], "down")

    def test_stale_unchecked_paused_and_maintenance_monitors_say_nothing(self):
        for suffix, kw in (("1", dict(age=2 * 60 + 61)), ("2", dict(last_checked=None)), ("3", dict(status="paused")),
                           ("4", dict(status="unknown")), ("5", dict(maintenance=int(time.time()) + 600))):
            put_monitor(5, f"m{suffix}.example.org:993", "tcp", **kw)
        for suffix in "1234":
            res = self.result(f"m{suffix}.example.org", ("imaps993",))
            self.assertEqual((res["verdict"], res["basis"], res["note"]), ("unknown", "none", "no_data"), suffix)
        res = self.result("m5.example.org", ("imaps993",))
        self.assertEqual((res["verdict"], res["note"]), ("unknown", "maintenance"))

    def test_a_monitor_with_a_longer_interval_is_fresh_for_twice_its_interval(self):
        put_monitor(5, "r.example.org:993", "tcp", interval=300, age=500)
        self.assertEqual(self.result("r.example.org", ("imaps993",))["verdict"], "up")

    def test_node_names_and_errors_are_plain_and_regions_are_capped(self):
        votes = [vote(f"Node <{i}> ‮{'x' * 80}", "down", error="Bad   <b>" + "e" * 200) for i in range(12)]
        _, chk = self.check(status="down", alert="down", votes=votes)
        self.assertEqual(len(chk["regions"]), 9)
        import re
        for node, status, latency, err in chk["regions"]:
            self.assertRegex(node, r"^[A-Za-z0-9 ._:()-]{1,40}$")
            self.assertRegex(err, r"^[A-Za-z0-9 ._:()-]{1,60}$")


class TestScopeAndRefusals(VerdictBase, unittest.TestCase):
    def test_scope_none_uses_no_monitor(self):
        put_monitor(5, "r.example.org:993", "tcp")
        database.set_peer_share_scope("none")
        res = self.result("r.example.org", ("imaps993",))
        self.assertEqual((res["verdict"], res["basis"], res["note"]), ("unknown", "none", "no_data"))

    def test_scope_admin_uses_only_the_admin_chat(self):
        put_monitor(5, "shared.example.org:993", "tcp")
        put_monitor(6, "private.example.org:993", "tcp")
        database.set_peer_share_scope("admin")
        database.set_config("admin_chat_id", "5")
        self.assertEqual(self.result("shared.example.org", ("imaps993",))["verdict"], "up")
        self.assertEqual(self.result("private.example.org", ("imaps993",))["verdict"], "unknown")

    def test_invalid_hosts_are_refused_in_place_with_zero_database_work(self):
        hosts = ["10.0.0.1", "1.2.3.4", "relay.example.org:443", "https://relay.example.org", "Relay.Example.Org",
                 "localhost", "intranet", "x.local", "x.internal", "x.lan", "x.localdomain", "a b.example.org",
                 "[::1]", "-a.example.org", "a..example.org", "a" * 64 + ".example.org", ("x" * 60 + ".") * 5 + "org",
                 "", "bücher.example.org"]
        from test_journal_connections import CountConnections
        with CountConnections() as reads:
            _, resp = self.ask(hosts + [None, 7])
        self.assertEqual(reads.calls, 0)
        self.assertEqual(resp["status"], "ok")
        self.assertEqual(len(resp["results"]), len(hosts) + 2)
        for res in resp["results"]:
            self.assertEqual((res["verdict"], res["basis"], res["note"], res["checks"]), ("refused", "none", "bad_target", []))
        self.assertEqual([r["host"] for r in resp["results"][:len(hosts)]], [sources.plain(h, 253) for h in hosts])

    def test_results_keep_order_and_echo_for_a_mix_of_good_and_bad_hosts(self):
        put_monitor(5, "good.example.org:993", "tcp")
        hosts = ["bad", "good.example.org", "10.1.1.1", "none.example.org"]
        _, resp = self.ask(hosts, ("imaps993",))
        self.assertEqual([r["host"] for r in resp["results"]], hosts)
        self.assertEqual([r["verdict"] for r in resp["results"]], ["refused", "up", "refused", "unknown"])

    def test_unknown_check_ids_get_a_note_and_other_checks_still_answer(self):
        put_monitor(5, "r.example.org:993", "tcp")
        res = self.result("r.example.org", ("imaps993", "ping22", "tcp9999"))
        self.assertEqual(res["note"], "unsupported_check")
        self.assertEqual([(c["id"], c["verdict"]) for c in res["checks"]], [("imaps993", "up")])  # never echoed
        self.assertEqual(res["verdict"], "up")

    def test_crosscheck_true_and_local_are_ignored_and_nothing_is_probed(self):
        put_monitor(5, "r.example.org:993", "tcp")
        _, resp = self.ask(["r.example.org", "nodata.example.org"], ("imaps993",), crosscheck=True,
                           local={"r.example.org": "setup: not online"})
        self.assertEqual([r["verdict"] for r in resp["results"]], ["up", "unknown"])
        self.assertEqual(resp["results"][1]["note"], "no_data")
        self.assertEqual(resp["caps"], ["verdict1"])
        for probe in self.probes:
            probe.assert_not_called()
        self.assertEqual(self.core.calls.count("send_msg"), 1)  # one reply mail, no peer mail


class TestRequestValidationAndLimits(VerdictBase, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.clock = Clock()
        self.enterContext(patch.object(bot, "_source_limiter", sources.SourceLimiter(clock=self.clock, wall=self.clock)))
        self.enterContext(patch.object(bot, "time", SimpleNamespace(
            time=self.clock, monotonic=self.clock, sleep=time.sleep, strftime=time.strftime, gmtime=time.gmtime)))

    def error(self, payload, now=None):
        before = len(self.core.sent)
        self.deliver(self.message(source_text("VERDICT_REQ", payload)))
        new = [json.loads(sources.extract_frame(t)[1]) for _, t in self.core.sent[before:]]
        return new[0] if new else None

    def test_bad_requests_get_an_error_with_the_request_id_or_nothing(self):
        base = req_payload(["a.example.org"])
        cases = [({**base, "v": 2}, "unsupported_version", {"max_v": 1}),
                 ({**base, "hosts": []}, "bad_request", {}),
                 ({**base, "hosts": "a.example.org"}, "bad_request", {}),
                 ({**base, "hosts": ["a.example.org"] * 51}, "too_many_hosts", {"max": 50}),
                 ({**base, "checks": []}, "bad_request", {}),
                 ({**base, "checks": ["imaps993", "smtps465", "tcp443", "tcp587"]}, "bad_request", {}),
                 ({**base, "checks": [1]}, "bad_request", {}),
                 ({**base, "kind": "other"}, "bad_request", {}),
                 ({**base, "ts": "now"}, "bad_request", {})]
        for i, (payload, code, extra) in enumerate(cases):
            self.clock.now += 3600  # fresh windows for each case
            payload = {**payload, "ts": payload["ts"] if isinstance(payload["ts"], str) else int(self.clock.now),
                       "answer_by": int(self.clock.now) + 120, "req_id": f"{i:02x}" * 12}
            resp = self.error(payload)
            self.assertEqual((resp["status"], resp["error"], resp["req_id"]), ("error", code, f"{i:02x}" * 12), code)
            for key, value in extra.items():
                self.assertEqual(resp[key], value)
        sent = len(self.core.sent)
        for bad_id in ("", "xyz", "G" * 20, "a" * 15, "a" * 65, 7, None):
            self.clock.now += 3600
            self.assertIsNone(self.error({**base, "req_id": bad_id}))
        self.assertEqual(len(self.core.sent), sent)

    def test_stale_requests_get_one_stale_answer_per_ten_minutes(self):
        now = int(self.clock.now)
        old = req_payload(["a.example.org"], now=now - 400, req_id="a" * 24)
        first = self.error(old)
        self.assertEqual((first["error"], first["now"]), ("stale", now))
        self.assertIsNone(self.error({**old, "req_id": "b" * 24}))
        self.clock.now += 601
        past_deadline = req_payload(["a.example.org"], now=int(self.clock.now) - 130, req_id="c" * 24)
        self.assertEqual(self.error(past_deadline)["error"], "stale")  # answer_by is over although ts is fresh

    def test_the_13th_request_in_an_hour_is_rate_limited_and_its_answers_are_limited_too(self):
        for i in range(12):
            payload = req_payload(["a.example.org"], now=self.clock.now, req_id=f"{i:024x}")
            self.assertEqual(self.error(payload)["status"], "ok", i)
            self.clock.now += 240
        # 12 requests over 44 minutes
        limited = self.error(req_payload(["a.example.org"], now=self.clock.now, req_id="f" * 24))
        self.assertEqual((limited["status"], limited["error"]), ("error", "rate_limited"))
        self.assertTrue(1 <= limited["retry_after"] <= 3600)
        answers = 1
        for i in range(10):
            self.clock.now += 1
            answers += self.error(req_payload(["a.example.org"], now=self.clock.now, req_id=f"{100 + i:024x}")) is not None
        self.assertEqual(answers, 3)  # at most 3 rate_limited answers an hour
        self.clock.now += 3600
        self.assertEqual(self.error(req_payload(["a.example.org"], now=self.clock.now, req_id="e" * 24))["status"], "ok")

    def test_a_replayed_request_id_does_no_new_work_and_its_answer_is_resent_at_most_every_5_s(self):
        put_monitor(5, "r.example.org:993", "tcp")
        payload = req_payload(["r.example.org"], ("imaps993",), now=self.clock.now, req_id="d" * 24)
        text = source_text("VERDICT_REQ", payload)
        self.deliver(self.message(text))
        first = len(self.core.sent)
        from test_journal_connections import CountConnections
        with CountConnections() as reads:
            self.deliver(self.message(text))             # within 5 s: dropped
            self.assertEqual(len(self.core.sent), first)
            for second in range(1, 30):
                self.clock.now += 6
                self.deliver(self.message(text))
        self.assertEqual(reads.calls, 0)  # a replay never reads a monitor
        resent = len(self.core.sent) - first
        self.assertEqual(resent, sources.REPLAYS_PER_MINUTE * 3)  # 6 a minute, 3 minutes
        self.assertEqual(len({t for _, t in self.core.sent}), 1)
        self.assertEqual(bot._source_limiter.requests_last_hour(SRC_FP), 1)

    def test_resend_uses_the_same_outbox_key_so_a_queued_copy_is_replaced(self):
        calls = []
        real = bot._dc_send_msg_with_stats
        self.enterContext(patch.object(bot, "_dc_send_msg_with_stats", lambda *a, **k: (calls.append(k), real(*a, **k))[1]))
        payload = req_payload(["r.example.org"], now=self.clock.now, req_id="9" * 24)
        text = source_text("VERDICT_REQ", payload)
        self.deliver(self.message(text))
        self.clock.now += 10
        self.deliver(self.message(text))
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0]["key"], ("src_resp", SRC_FP, "9" * 24))
        self.assertEqual(calls[0]["key"], calls[1]["key"])
        self.assertEqual(calls[0]["kind"], "source")
        self.assertTrue(1 <= calls[0]["expires_in"] <= 120)

    def test_a_chat_flooding_frames_is_dropped_before_any_core_call(self):
        payload = req_payload(["r.example.org"], now=self.clock.now)
        text = source_text("VERDICT_REQ", payload)
        for _ in range(sources.FRAMES_PER_MINUTE):
            self.deliver(self.message(text))
        self.core.calls.clear()
        for _ in range(20):
            self.deliver(self.message(text))
        self.assertNotIn("get_contact_encryption_info", self.core.calls)

    def test_request_from_a_removed_source_is_ignored(self):
        database.remove_source(SRC_FP)
        bot._forget_sources(SRC_FP)
        self.assertIsNone(self.error(req_payload(["a.example.org"], now=self.clock.now)))


class TestResponseSize(VerdictBase, unittest.TestCase):
    def test_the_worst_case_stays_under_128_kb_and_keeps_the_verdicts(self):
        votes = [vote(f"Node-{i}", "down", 100, "e" * 60, local=i == 0) for i in range(9)]
        hosts = [f"relay{i}.example.org" for i in range(50)]
        for host in hosts:
            for url, mtype in ((f"{host}:993", "tcp"), (f"smtp://{host}:465", "smtp"), (f"{host}:587", "tcp")):
                put_monitor(5, url, mtype, status="down", alert="down", votes=votes)
        _, resp = self.ask(hosts, ("imaps993", "smtps465", "tcp587"))
        size = len(sources.frame("VERDICT_RESP", resp).encode())
        self.assertLessEqual(size, sources.MAX_RESP_BYTES)
        self.assertEqual([r["verdict"] for r in resp["results"]], ["down"] * 50)
        self.assertEqual([r["host"] for r in resp["results"]], hosts)
        self.assertEqual(resp["results"][0]["checks"][0]["regions"], [])  # regions went first

    def test_a_normal_response_keeps_its_regions(self):
        put_monitor(5, "r.example.org:993", "tcp", status="down", alert="down", votes=[vote("A", "down")] * 5)
        res = self.result("r.example.org", ("imaps993",))
        self.assertEqual(len(res["checks"][0]["regions"]), 5)


if __name__ == "__main__":
    unittest.main()
