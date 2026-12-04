"""Sources (3.3.0), fixes after the independent review of PR #10 (F1-F8)."""
import json
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from source_helpers import OTHER_FP, PEER_FP, SRC_FP, SourceFixture, put_monitor, req_payload, source_text, vote

import bot
import database
import sources


class Clock:
    def __init__(self):
        self.now = 1_800_000_000.0

    def __call__(self):
        return self.now


def peer_frame(kind, payload):
    return f"[UPTIME_PEER_{kind}]\n{json.dumps(payload)}\n[/UPTIME_PEER_{kind}]"


class TestF1PeerFramesAreNeverSwallowed(SourceFixture, unittest.TestCase):
    """A text that merely contains the source marker is not a source frame, with the flag on or off."""

    def setUp(self):
        self.setup_sources()
        self.bind_source()
        self.core.add_contact(43, "peer@example.org", PEER_FP)
        database.add_or_update_peer("peer@example.org", "Peer", 5, int(time.time()), fingerprint=PEER_FP)
        self.resp = self.enterContext(patch.object(bot, "handle_peer_check_batch_resp"))
        self.req = self.enterContext(patch.object(bot, "handle_peer_check_batch_req"))

    def send(self, kind, payload, flag):
        with patch.object(bot, "SOURCES_ENABLED", flag):
            self.deliver(self.message(peer_frame(kind, payload), from_id=43, chat_id=5))

    def test_batch_resp_and_req_with_the_marker_in_an_error_or_a_url_reach_their_handlers(self):
        marker = "[UPTIME_SRC_X]"
        resp = {"req_id": "r" * 16, "results": [{"status": "down", "error_msg": f"SMTP: greeting 554 {marker} go away"}]}
        req = {"req_id": "q" * 16, "targets": [{"url": f"https://example.org/{marker}/x", "type": "http"}]}
        for flag in (True, False):
            self.resp.reset_mock()
            self.req.reset_mock()
            self.send("CHECK_BATCH_RESP", resp, flag)
            self.send("CHECK_BATCH_REQ", req, flag)
            self.assertEqual((self.resp.call_count, self.req.call_count), (1, 1), f"flag={flag}")
        # a marker at the very start of the text cannot be a peer frame either, and a peer marker inside wins
        text = f"[UPTIME_SRC_VERDICT_REQ]\n{peer_frame('CHECK_BATCH_RESP', resp)}"
        self.resp.reset_mock()
        self.deliver(self.message(text, from_id=43, chat_id=5))
        self.assertEqual(self.sent_sources(), [])

    def sent_sources(self):
        return [t for _, t in self.core.sent if sources.frame_kind(t)]

    def test_a_group_message_with_the_marker_is_handled_as_on_main(self):
        self.core.chats[20] = "Group"
        token = database.create_source_invite()
        hello = source_text("HELLO", {"v": 1, "token": token, "name": "X", "caps": ["verdict1"]})
        self.core.add_contact(50, "human@example.org", OTHER_FP)
        self.core.calls.clear()
        self.deliver(self.message(hello, from_id=50, chat_id=20))
        self.assertEqual(database.get_all_sources()[0]["fingerprint"], SRC_FP)  # only the bound one
        self.assertNotIn("get_contact_encryption_info", self.core.calls)
        self.assertEqual(self.core.sent, [])  # no greeting in a group, no reply

    def test_text_that_only_contains_the_marker_in_a_one_to_one_chat_is_an_ordinary_message(self):
        self.core.add_contact(51, "human@example.org", OTHER_FP)
        self.deliver(self.message("look at [UPTIME_SRC_HELLO] in the middle", from_id=51, chat_id=21, is_bot=False))
        self.assertEqual(database.get_config("greeted_51"), "1")  # the greeting of main

    def test_flag_off_is_main_for_every_message(self):
        with patch.object(bot, "SOURCES_ENABLED", False):
            with patch.object(bot, "_handle_source_frame", wraps=bot._handle_source_frame) as handler:
                self.core.add_contact(51, "human@example.org", OTHER_FP)
                self.deliver(self.message(source_text("VERDICT_REQ", req_payload(["a.example.org"])), chat_id=7))
        # the frame is not answered, the chat of a source is no special case, the greeting of main goes out
        self.assertEqual(self.responses(), [])
        self.assertEqual(database.get_config("greeted_42"), "1")


class TestF2ReplayBudget(SourceFixture, unittest.TestCase):
    def setUp(self):
        self.setup_sources()
        self.bind_source()
        self.clock = Clock()
        self.enterContext(patch.object(bot, "_source_limiter", sources.SourceLimiter(clock=self.clock, wall=self.clock)))
        self.enterContext(patch.object(bot, "time", SimpleNamespace(
            time=self.clock, monotonic=self.clock, sleep=time.sleep, strftime=time.strftime, gmtime=time.gmtime)))
        database.set_peer_share_scope("all")
        self.sends = []
        real = bot._dc_send_msg_with_stats
        self.enterContext(patch.object(bot, "_dc_send_msg_with_stats",
                                       lambda *a, **k: (self.sends.append((self.clock.now, k.get("priority"))), real(*a, **k))[1]))

    def test_replays_of_many_ids_stay_under_6_a_minute_and_20_an_hour_and_resends_are_peer_priority(self):
        texts = []
        for i in range(12):
            payload = req_payload(["r.example.org"], now=self.clock.now, req_id=f"{i:024x}")
            texts.append(source_text("VERDICT_REQ", payload))
            self.deliver(self.message(texts[-1]))
            self.clock.now += 20  # 12 requests in 4 minutes; the ids stay cached for 10 minutes
        firsts = list(self.sends)
        self.assertEqual([p for _, p in firsts], [bot.PRIO_REPLY] * 12)
        self.sends.clear()
        start = self.clock.now
        for second in range(340):  # one replay a second, cycling the ids, while all 12 ids are cached
            self.clock.now = start + second
            self.deliver(self.message(texts[second % 12]))
        times = [t for t, _ in self.sends]
        self.assertTrue(all(p == bot.PRIO_PEER for _, p in self.sends))
        self.assertLessEqual(len(times), sources.REPLAYS_PER_HOUR)
        for t in times:
            self.assertLessEqual(sum(1 for u in times if t - 60 < u <= t), sources.REPLAYS_PER_MINUTE)
        self.assertEqual(len(times), sources.REPLAYS_PER_HOUR)  # the hourly budget is used up, not zero
        self.assertEqual(sum(1 for t in times if t < start + 60), sources.REPLAYS_PER_MINUTE)


class TestF3PairingIsNotStarved(SourceFixture, unittest.TestCase):
    def setUp(self):
        self.setup_sources()

    def test_junk_hellos_from_strangers_do_not_use_up_what_a_valid_pairing_needs(self):
        for i in range(10):  # encrypted junk from ten strangers, one chat each
            self.core.add_contact(200 + i, f"s{i}@example.org", f"{i + 1:040X}")
            self.deliver(self.message(source_text("HELLO", {"v": 1, "token": "junk"}), from_id=200 + i, chat_id=300 + i))
        for i in range(40):  # unencrypted ones and a group never touch the global budget
            self.deliver(self.message(source_text("HELLO", {"v": 1, "token": "junk"}), from_id=200, chat_id=400 + i, padlock=False))
        self.core.chats[500] = "Group"
        for i in range(40):
            self.deliver(self.message(source_text("HELLO", {"v": 1, "token": "junk"}), from_id=200, chat_id=500))
        token = database.create_source_invite()
        self.deliver(self.message(source_text("HELLO", {"v": 1, "token": token, "name": "Bouncer", "caps": ["verdict1"]})))
        self.assertEqual([s["fingerprint"] for s in database.get_all_sources()], [SRC_FP])

    def test_thirty_encrypted_stranger_chats_in_one_minute_do_delay_a_pairing(self):
        """Documented behaviour: the global budget of 30 key lookups a minute is used up by 30 encrypted 1:1 chats."""
        for i in range(sources.HELLO_VERIFICATIONS_PER_MINUTE):
            self.core.add_contact(600 + i, f"s{i}@example.org", f"{i + 1:040X}")
            self.deliver(self.message(source_text("HELLO", {"v": 1, "token": "junk"}), from_id=600 + i, chat_id=700 + i))
        token = database.create_source_invite()
        self.deliver(self.message(source_text("HELLO", {"v": 1, "token": token, "name": "Bouncer"})))
        self.assertEqual(database.get_all_sources(), [])  # delayed: the token is still good a minute later
        self.assertEqual(database.bind_source_with_token(token, SRC_FP, "b@example.org", "B", 7), "ok")

    def test_one_stranger_chat_has_its_own_small_budget_before_any_core_call(self):
        self.core.add_contact(201, "s@example.org", OTHER_FP)
        for _ in range(sources.UNBOUND_FRAMES_PER_MINUTE):
            self.deliver(self.message(source_text("HELLO", {"v": 1, "token": "junk"}), from_id=201, chat_id=301))
        self.core.calls.clear()
        for _ in range(20):
            self.deliver(self.message(source_text("HELLO", {"v": 1, "token": "junk"}), from_id=201, chat_id=301))
        self.assertNotIn("get_contact_encryption_info", self.core.calls)
        self.assertNotIn("get_basic_chat_info", self.core.calls)


class TestF4UnknownPeerHelloCost(SourceFixture, unittest.TestCase):
    def test_an_unknown_peer_hello_costs_what_it_cost_on_3_2_0(self):
        self.setup_sources()
        self.bind_source()
        self.core.add_contact(60, "x@example.org", OTHER_FP)
        text = peer_frame("HELLO", {"node_name": "E", "invite_token": "bad"})
        from test_journal_connections import CountConnections
        self.core.calls.clear()
        with CountConnections() as reads:
            self.deliver(self.message(text, from_id=60, chat_id=61))
        # 3.2.0 (measured on main with a keyed sender): get_basic_chat_info, get_contact, get_contact_encryption_info
        # (+ the one-time own-key lookup) and 3 reads; before the fix this branch added a key lookup and a read
        self.assertEqual(sorted(c for c in self.core.calls if c not in ("get_message", "get_chat_securejoin_qr_code")),
                         ["get_basic_chat_info", "get_contact", "get_contact_encryption_info"])
        self.assertEqual(reads.calls, 3)


class TestF5UnknownChecksAndHugeEchoes(SourceFixture, unittest.TestCase):
    def setUp(self):
        self.setup_sources()
        self.bind_source()
        database.set_peer_share_scope("all")

    def test_the_7988_byte_request_is_answered_small_and_not_busy(self):
        checks = ["c" * 2000, "d" * 2000, "e" * 2000]
        hosts = ["h" * 20 + str(i) for i in range(50)]  # no dot: refused
        payload = req_payload(hosts, checks)
        text = source_text("VERDICT_REQ", payload)
        self.assertLess(len(text.encode()), sources.MAX_FRAME_BYTES)
        self.deliver(self.message(text))
        (resp,) = self.responses()
        self.assertEqual(resp["status"], "ok")
        self.assertLess(len(json.dumps(resp)), sources.MAX_RESP_BYTES)
        self.assertNotIn("c" * 100, json.dumps(resp))

    def test_unknown_ids_are_not_echoed_and_the_echoed_host_is_capped_and_plain(self):
        put_monitor(5, "r.example.org:993", "tcp")
        payload = req_payload(["r.example.org", "A" * 300 + "<b>"], ["imaps993", "evil<id>"])
        self.deliver(self.message(source_text("VERDICT_REQ", payload)))
        (resp,) = self.responses()
        good, bad = resp["results"]
        self.assertEqual((good["verdict"], good["note"]), ("up", "unsupported_check"))
        self.assertEqual([c["id"] for c in good["checks"]], ["imaps993"])
        self.assertEqual((bad["verdict"], len(bad["host"])), ("refused", 253))
        self.assertNotIn("<", json.dumps(resp))
        only_unknown = req_payload(["r.example.org"], ["zzz"])
        self.deliver(self.message(source_text("VERDICT_REQ", only_unknown)))
        res = self.responses()[-1]["results"][0]
        self.assertEqual((res["verdict"], res["note"], res["checks"]), ("unknown", "unsupported_check", []))


class TestF6DownBackoff(SourceFixture, unittest.TestCase):
    def setUp(self):
        self.setup_sources()
        self.bind_source()
        database.set_peer_share_scope("all")

    def test_a_relay_down_for_days_still_answers_down_at_every_backoff_step(self):
        now = int(time.time())
        for days, every in ((0.5, 60), (1, 300), (7, 900), (14, 3600), (30, 86400)):
            url = f"d{int(days * 10)}.example.org:993"
            with database._writer_transaction() as conn:
                conn.execute(
                    "INSERT INTO resources (dc_chat_id, name, url, type, interval, status, last_checked, alert_state, "
                    "last_votes, maintenance_until, last_changed) VALUES (5,?,?,?,60,'down',?,'down',?,0,?)",
                    (url, url, "tcp", now - every - 30, json.dumps([vote("A", "down")]), now - int(days * 86400) - 5))
            self.deliver(self.message(source_text("VERDICT_REQ", req_payload([url.split(":")[0]], ["imaps993"]))))
            res = self.responses()[-1]["results"][0]
            self.assertEqual(res["verdict"], "down", f"{days} days down, checked every {every} s")
            # and one that is older than the backoff allows is stale again
            with database._writer_transaction() as conn:
                conn.execute("UPDATE resources SET last_checked = ? WHERE url = ?", (now - 2 * every - 120, url))
            self.deliver(self.message(source_text("VERDICT_REQ", req_payload([url.split(":")[0]], ["imaps993"]))))
            self.assertEqual(self.responses()[-1]["results"][0]["note"], "no_data")


class TestN1BackoffOnlyForDown(SourceFixture, unittest.TestCase):
    def setUp(self):
        self.setup_sources()
        self.bind_source()
        database.set_peer_share_scope("all")

    def row(self, url, alert, status="down", age=7000, down_days=20):
        now = int(time.time())
        with database._writer_transaction() as conn:
            conn.execute(
                "INSERT INTO resources (dc_chat_id, name, url, type, interval, status, last_checked, alert_state, "
                "last_votes, maintenance_until, last_changed) VALUES (5,?,?,?,60,?,?,?,?,0,?)",
                (url, url, "tcp", status, now - age, alert, json.dumps([vote("A", "up"), vote("B", "up")]),
                 now - down_days * 86400))

    def answer(self, host):
        self.deliver(self.message(source_text("VERDICT_REQ", req_payload([host], ["imaps993"]))))
        return self.responses()[-1]["results"][0]

    def test_locally_down_for_days_but_up_or_degraded_by_quorum_is_unknown_when_the_data_is_old(self):
        for alert in ("up", "degraded"):
            self.row(f"{alert}.example.org:993", alert)
            res = self.answer(f"{alert}.example.org")
            self.assertEqual((res["verdict"], res["basis"], res["note"]), ("unknown", "none", "no_data"), alert)

    def test_the_same_rows_answer_while_fresh_and_a_stale_down_still_answers_down(self):
        self.row("fresh.example.org:993", "up", age=100)
        self.assertEqual(self.answer("fresh.example.org")["verdict"], "up")
        self.row("gone.example.org:993", "down", age=7000)  # backoff 900 s after 20 days: 7000 s is within 2 h
        self.assertEqual(self.answer("gone.example.org")["verdict"], "down")


class TestF8AckGap(SourceFixture, unittest.TestCase):
    def test_a_repeated_hello_is_acked_again_at_most_once_in_ten_minutes(self):
        self.setup_sources()
        self.bind_source()
        clock = Clock()
        self.enterContext(patch.object(bot, "_source_limiter", sources.SourceLimiter(clock=clock, wall=clock)))
        hello = source_text("HELLO", {"v": 1, "token": "x"})
        acks = lambda: [t for _, t in self.core.sent if sources.frame_kind(t) == "HELLO_ACK"]  # noqa: E731
        for _ in range(3):
            self.deliver(self.message(hello))
            clock.now += 200
        self.assertEqual(len(acks()), 1)
        clock.now += 600
        self.deliver(self.message(hello))
        self.assertEqual(len(acks()), 2)


if __name__ == "__main__":
    unittest.main()
