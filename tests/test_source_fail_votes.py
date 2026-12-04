"""3.3.2: a relay that only this node cannot reach is answered from the stored votes, never as one local "up" vote.

Unit cases for the answer rules (the stored states are the ones tests/test_source_lone_reality.py produces with
the real check path), the flag that restores the 3.3.0 answers, a check of the response against the rules of the
Bouncer client's parser, and the scale test: 1,050 monitors, one request of 50 hosts x 3 checks costs the same
connections and statements as on 3.3.0, writes nothing, probes nothing and sends nothing to peers. The naive
per-row twin breaks the statement bound."""
import json
import sqlite3
import time
import unittest
from unittest.mock import Mock, patch

from source_helpers import SourceFixture, put_monitor, req_payload, source_text, vote
from test_source_scale import CHATS, Meter, ScaleBase

import bot
import database
import sources

PEERS = [f"Node-{i}" for i in range(8)]


def masked(node):
    return {"node": node, "status": "unstable", "latency_ms": None, "error": "node network unstable", "local": True}


def peers_up():
    return [vote(n, "up", 50) for n in PEERS]


def put_local(url, status, age=10, node=None):
    """This node's own latest measurement of a target, as record_check_results writes it with the check."""
    at = int(time.time()) - age
    with database._writer_transaction() as conn:
        conn.execute("INSERT OR REPLACE INTO peer_measurements (url, node_name, status, latency_ms, error_msg, "
                     "last_checked, received_at) VALUES (?,?,?,?,?,?,?)",
                     (url, node or database.get_local_node_name(), status, None, "timeout" if status != "up" else None, at, at))


class Base(SourceFixture):
    def setUp(self):
        self.setup_sources()
        self.bind_source()
        database.set_peer_share_scope("all")
        self.node = database.get_local_node_name()
        self.seen = self.enterContext(patch.object(bot, "_source_vote_seen", Mock(return_value=True)))

    def result(self, host="relay.example.org", checks=("tcp443",)):
        payload = req_payload([host], checks)
        before = len(self.core.sent)
        self.deliver(self.message(source_text("VERDICT_REQ", payload)))
        resp = [json.loads(sources.extract_frame(t)[1]) for _, t in self.core.sent[before:]
                if sources.frame_kind(t) == "VERDICT_RESP"][0]
        self.assertEqual(resp["status"], "ok")
        return resp["results"][0]


class TestAnswerRules(Base, unittest.TestCase):
    real_seen = staticmethod(bot._source_vote_seen)
    URL = "relay.example.org:443"

    def row(self, **kw):
        put_monitor(5, self.URL, "tcp", **kw)

    def test_unstable_node_up_up_is_answered_from_the_votes_with_eight_voters(self):
        self.row(status="up", alert="up", age=30, votes=[masked(self.node)] + peers_up())
        put_local(self.URL, "down", age=30)
        res = self.result()
        self.assertEqual((res["verdict"], res["basis"], res["voters"]), ("up", "monitor", 8))  # the masked vote is no voter
        regions = res["checks"][0]["regions"]
        self.assertEqual(regions[0][:2], [self.node, "unknown"])  # first, shown as unknown (the client has no "unstable")
        self.assertEqual(regions[0][3], "node network unstable")
        self.assertEqual(sum(1 for r in regions if r[1] == "up"), 8)

    def test_degraded_by_quorum_has_nine_voters_and_the_local_node_down(self):
        self.row(status="up", alert="degraded", votes=[vote(self.node, "down", None, "timeout", local=True)] + peers_up())
        put_local(self.URL, "down")
        res = self.result()
        self.assertEqual((res["verdict"], res["voters"]), ("degraded", 9))
        self.assertEqual(res["checks"][0]["regions"][0][:2], [self.node, "down"])

    def test_after_a_restart_a_partial_outage_has_no_answer_until_a_vote_ran_in_this_process(self):
        self.row(status="up", alert="degraded", votes=[vote(self.node, "down", local=True)] + peers_up())
        put_local(self.URL, "down")
        self.seen.return_value = False   # no vote in memory yet (the real check is a lookup in bot._vote_cache)
        self.assertEqual((self.result()["verdict"], self.result()["note"]), ("unknown", "no_data"))
        self.seen.return_value = True
        self.assertEqual(self.result()["verdict"], "degraded")

    def test_the_restart_guard_is_a_memory_lookup_of_the_targets_vote(self):
        row = {"type": "tcp", "url": self.URL}
        real = self.seen._mock_wraps or type(self).real_seen
        with patch.dict(bot._vote_cache, {}, clear=True):
            self.assertFalse(real(row))
            bot._vote_cache[bot._cross_check_key(row)] = object()
            self.assertTrue(real(row))

    def test_a_row_that_is_up_by_quorum_is_not_held_back_by_the_restart_guard(self):
        self.row(status="up", alert="up", votes=[masked(self.node)] + peers_up())  # case B: votes are rewritten every failed check
        put_local(self.URL, "down")
        self.seen.return_value = False
        self.assertEqual(self.result()["voters"], 8)

    def test_a_healthy_monitor_whose_local_check_succeeded_is_one_local_vote(self):
        self.row(status="up", alert="up", votes=[masked(self.node)] + peers_up())  # old votes from an earlier failure
        put_local(self.URL, "up")
        res = self.result()
        self.assertEqual((res["verdict"], res["voters"]), ("up", 1))
        self.assertEqual(res["checks"][0]["regions"][0][:2], [self.node, "up"])

    def test_a_healthy_monitor_with_no_local_measurement_is_unchanged(self):
        self.row(status="up", alert="up", votes=peers_up())
        self.assertEqual(self.result()["voters"], 1)

    def test_a_local_failure_older_than_the_row_is_not_used(self):
        self.row(status="up", alert="up", age=5, votes=[masked(self.node)] + peers_up())
        put_local(self.URL, "down", age=200)  # the monitor was written by a later check that this node passed
        self.assertEqual(self.result()["voters"], 1)

    def test_a_local_failure_without_two_voters_in_the_votes_is_unknown_never_one_local_up(self):
        for votes in (None, [], [vote(self.node, "down", local=True)], [masked(self.node), vote("N0", "up")]):
            with self.subTest(votes=votes):
                self.row(status="up", alert="up", votes=votes)
                put_local(self.URL, "down")
                res = self.result()
                self.assertEqual((res["verdict"], res["basis"], res["note"]), ("unknown", "none", "no_data"))
                with database._writer_transaction() as conn:
                    conn.execute("DELETE FROM resources")

    def test_the_stored_down_with_alert_up_transient_never_contradicts_itself(self):
        self.row(status="down", alert="up", votes=None)
        res = self.result()
        self.assertEqual((res["verdict"], res["note"]), ("unknown", "no_data"))  # 3.3.0: "up" with one local "down" region

    def test_the_stored_down_with_alert_up_and_votes_answers_from_them(self):
        self.row(status="down", alert="up", votes=[vote(self.node, "down", local=True)] + peers_up())
        res = self.result()
        self.assertEqual((res["verdict"], res["voters"]), ("up", 9))

    def test_down_by_quorum_keeps_its_answer_even_with_one_vote(self):
        self.row(status="down", alert="down", votes=None)
        res = self.result()
        self.assertEqual((res["verdict"], res["voters"]), ("down", 1))  # fail-safe, as on 3.3.0

    def test_a_response_follows_the_bouncer_parser_rules(self):
        """The Bouncer client keeps verdict, voters, age, regions per check (at most 9, state up/degraded/down/unknown,
        name and error reduced to [A-Za-z0-9 ._:()-]); decide_host needs voters >= 2 on the same host network."""
        self.row(status="up", alert="up", votes=[masked(self.node)] + peers_up() + [vote("Node-9", "up")])
        put_local(self.URL, "down")
        res = self.result()
        regions = res["checks"][0]["regions"]
        self.assertLessEqual(len(regions), 9)
        for name, state, latency, err in regions:
            self.assertIn(state, ("up", "degraded", "down", "unknown"))
            self.assertRegex(name, r"^[A-Za-z0-9 ._:()-]+$")
            self.assertTrue(err is None or (len(err) <= 60 and not set(err) - set(
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ._:()-")))
            self.assertTrue(latency is None or isinstance(latency, int))
        self.assertGreaterEqual(res["voters"], 2)
        self.assertEqual(regions[0][0], self.node)  # the local node stays first when the list is cut to 9

    def test_flag_off_answers_exactly_as_3_3_0(self):
        with patch.object(bot, "SOURCE_LOCAL_FAIL_VOTES", False):
            self.row(status="up", alert="up", votes=[masked(self.node)] + peers_up())
            put_local(self.URL, "down")
            res = self.result()
            self.assertEqual((res["verdict"], res["voters"]), ("up", 1))  # the single local vote of 3.3.0
            self.assertEqual(res["checks"][0]["regions"][0][:2], [self.node, "up"])
            with database._writer_transaction() as conn:
                conn.execute("DELETE FROM resources")
            self.row(status="down", alert="up", votes=None)
            res = self.result()
            self.assertEqual((res["verdict"], res["voters"]), ("up", 1))  # the contradiction 3.3.0 sent
            self.assertEqual(res["checks"][0]["regions"][0][:2], [self.node, "down"])


class TestStatements(Base, unittest.TestCase):
    def test_the_local_measurement_comes_in_the_same_statement(self):
        statements = []
        real = database._connect

        def connect(*a, **k):
            conn = real(*a, **k)
            conn.set_trace_callback(statements.append)
            return conn

        for i in range(40):
            put_monitor(5, f"r{i}.example.org:443", "tcp", votes=[masked(self.node)] + peers_up())
            put_local(f"r{i}.example.org:443", "down")
        urls = [f"r{i}.example.org:443" for i in range(40)]
        with patch.object(database, "_connect", connect):
            rows, _ = database.get_source_monitors(urls, ("peer_share_scope",), self.node)
        self.assertEqual(len(rows), 40)
        self.assertTrue(all(r["local_status"] == "down" for r in rows))
        selects = [s for s in statements if s.lstrip().upper().startswith("SELECT")]
        self.assertEqual(len(selects), 2)  # the settings and one chunk of monitors, joined with the measurements
        statements.clear()
        with patch.object(database, "_connect", connect):
            rows, _ = database.get_source_monitors(urls, ("peer_share_scope",))
        self.assertEqual(len([s for s in statements if s.lstrip().upper().startswith("SELECT")]), 2)
        self.assertNotIn("local_status", rows[0])  # flag off: the statement of 3.3.0


class Counter:
    """Reader connections, SELECT statements and writer transactions of one answer."""

    def __init__(self):
        self.statements, self.connections, self.writes = [], 0, 0

    def __enter__(self):
        real, real_writer = database._connect, database._writer_transaction

        def connect(*a, **k):
            self.connections += 1
            conn = real(*a, **k)
            conn.set_trace_callback(self.statements.append)
            return conn

        def writer(*a, **k):
            self.writes += 1
            return real_writer(*a, **k)

        self.patches = [patch.object(database, "_connect", connect), patch.object(database, "_writer_transaction", writer)]
        for p in self.patches:
            p.start()
        return self

    def __exit__(self, *exc):
        for p in self.patches:
            p.stop()

    @property
    def selects(self):
        return len([s for s in self.statements if s.lstrip().upper().startswith("SELECT")])


def naive_local_answer(bot_, accid, req, node_name, now):
    """A per-row version of the new rule: the monitors as on 3.3.0, then one connection and one query for each row
    to ask for this node's own measurement."""
    plans, urls = sources.plan_request(req, bot._source_host_safe)
    found, settings = database.get_source_monitors(urls, ("peer_share_scope", "admin_chat_id"))
    rows = bot._filter_peer_shareable_resources(
        bot_, accid, found, scope=database.peer_share_scope_from(settings.get("peer_share_scope")),
        admin_chat=settings.get("admin_chat_id"))
    for row in rows:
        conn = database._connect()
        try:
            got = conn.execute("SELECT status, last_checked FROM peer_measurements WHERE url = ? AND node_name = ?",
                               (row["url"], node_name)).fetchone()
        finally:
            conn.close()
        row["local_status"], row["local_checked"] = got if got else (None, None)
    results = sources.compose(plans, rows, node_name, now, bot._source_row_interval, fail_votes=True)
    return sources.frame("VERDICT_RESP", {"v": 1, "req_id": req.req_id, "ts": int(now), "status": "ok",
                                          "node_name": node_name, "version": bot.VERSION, "caps": sources.CAPS,
                                          "results": results})


class TestScale(ScaleBase, unittest.TestCase):
    """1,050 monitors; 150 relays x 3 monitors fail only on this node (up/up, masked local vote, 8 peers up)."""

    def setUp(self):
        super().setUp()
        self.node = database.get_local_node_name()
        votes = json.dumps([masked(self.node)] + peers_up())
        now = int(time.time())
        with database._writer_transaction() as conn:
            conn.execute("UPDATE resources SET status='up', alert_state='up', last_votes=?, last_checked=? "
                         "WHERE url LIKE 'relay%' OR url LIKE 'smtp://relay%'", (votes, now - 20))
            urls = [r[0] for r in conn.execute("SELECT url FROM resources WHERE url LIKE 'relay%' OR url LIKE 'smtp://relay%'")]
            conn.executemany("INSERT INTO peer_measurements (url, node_name, status, last_checked, received_at) "
                             "VALUES (?,?,?,?,?)", [(u, self.node, "down", now - 20, now - 20) for u in urls])

    def run_answer(self, answer, flag=True):
        _, req = self.request()
        bot._admin_chat_membership_cache.clear()
        with patch.object(bot, "SOURCE_LOCAL_FAIL_VOTES", flag), Counter() as counter, Meter(self.core) as meter:
            text = answer(self.client, 1, req, self.node, time.time())
        return counter, meter, text

    def test_a_50_host_request_costs_what_it_cost_on_3_3_0_and_writes_nothing(self):
        before, _, _ = self.run_answer(bot._answer_source_request, flag=False)  # the 3.3.0 statement
        counter, meter, text = self.run_answer(bot._answer_source_request)
        self.assertEqual((counter.connections, counter.selects), (before.connections, before.selects))
        self.assertEqual((counter.connections, counter.selects, counter.writes), (1, 2, 0))
        self.assertEqual((meter.probe.call_count, meter.peer_mail.call_count), (0, 0))
        results = json.loads(sources.extract_frame(text)[1])["results"]
        self.assertTrue(all(r["verdict"] == "up" and r["voters"] == 8 for r in results))
        self.assertLessEqual(len(text.encode()), sources.MAX_RESP_BYTES)

    def test_the_naive_per_row_twin_breaks_the_statement_bound(self):
        counter, _, text = self.run_answer(naive_local_answer)
        self.assertGreater(counter.connections, 100)
        self.assertGreater(counter.selects, 100)
        results = json.loads(sources.extract_frame(text)[1])["results"]
        self.assertTrue(all(r["voters"] == 8 for r in results))  # same answer, many more statements


if __name__ == "__main__":
    unittest.main()
