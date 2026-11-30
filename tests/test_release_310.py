"""3.1.0: fixes of the 2026-11-30 security and load audit. Every scale test asserts a bound on database
connections, core RPC calls or DNS lookups per pass or per message, not only the output."""
import asyncio
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bot
import database
import outbox as outbox_module
from watchdog import Watchdog

NOW = 1_800_000_000


class Base(unittest.TestCase):
    def setUp(self):
        self.orig_db = database.DB_PATH
        database.close_db()
        self.tmp = tempfile.TemporaryDirectory()
        database.DB_PATH = str(Path(self.tmp.name) / "r310.db")
        database.init_db()
        env = patch.dict(os.environ, {"ADMIN_DC_EMAIL": "", "ADMIN_DC_FINGERPRINT": ""})
        env.start()
        self.addCleanup(env.stop)
        # Caches of 3.1.0; absent on 3.0.9, so these tests can also run against it
        for name, reset in (("_quorum_ctx", lambda c: c.update(at=float("-inf"))), ("_status_chat_info", dict.clear),
                            ("_status_push_sig", dict.clear),
                            ("_admin_contact_cache", lambda c: c.update(at=0.0, id=None, miss_key=None))):
            if hasattr(bot, name):
                reset(getattr(bot, name))
        bot._command_windows.clear()
        bot._command_warnings.clear()

    def tearDown(self):
        database.close_db()
        database.DB_PATH = self.orig_db
        self.tmp.cleanup()

    def count_connections(self):
        """Patch database._connect and return the call counter."""
        real = database._connect
        counter = Mock(side_effect=real)
        patcher = patch.object(database, "_connect", counter)
        patcher.start()
        self.addCleanup(patcher.stop)
        return counter


# ---- #1 batch parse without DNS --------------------------------------------------------------

class BatchParseHasNoDns(Base):
    def test_parse_batch_targets_does_not_resolve_names(self):
        targets = [{"url": f"https://host{i}.example.org/", "type": "http"} for i in range(100)]
        bot._dns_cache.clear()
        with patch("socket.getaddrinfo", side_effect=AssertionError("DNS lookup in batch parse")) as lookup, \
             patch.object(bot, "_submit_bounded", side_effect=AssertionError("DNS worker used in batch parse")):
            parsed = bot._parse_batch_targets(targets)
        lookup.assert_not_called()
        self.assertEqual(len([t for t in parsed if t]), 100)

    def test_literal_private_and_bad_targets_are_still_refused_in_parse(self):
        parsed = bot._parse_batch_targets([{"url": "http://127.0.0.1/", "type": "http"},
                                           {"url": "http://localhost/", "type": "http"},
                                           {"url": "not a url", "type": "http"},
                                           {"url": "https://ok.example.org/", "type": "http"}])
        self.assertEqual([t is None for t in parsed], [True, True, True, False])

    def test_name_resolving_to_a_private_address_abstains_at_probe_time(self):
        """No DNS in the parse, but such a name still never gets a connection: the probe refuses it and the
        answer is a skip, not a DOWN vote."""
        async def go():
            with patch.object(bot, "resolve_host_safe", AsyncMock(side_effect=bot.BlockedAddressError("private"))):
                return await bot._answer_one_for_test([{"url": "https://home.example.org/", "type": "http"}]) \
                    if hasattr(bot, "_answer_one_for_test") else None
        # exercised through run_single_check directly
        async def check():
            with patch.object(bot, "resolve_host_safe", AsyncMock(side_effect=bot.BlockedAddressError("private"))):
                return await bot.run_single_check({"id": 0, "url": "https://home.example.org/", "type": "http"})
        is_up, error, _ = asyncio.run(check())
        self.assertFalse(is_up)
        self.assertEqual(error, bot.BLOCKED_TARGET_MSG)
        self.assertIsNone(bot.for_peers(is_up, error))


# ---- #2 outbox heartbeat ---------------------------------------------------------------------

class OutboxHeartbeat(Base):
    def test_beats_while_idle_and_stops_while_a_send_hangs(self):
        beats = []
        box = outbox_module.Outbox()
        box.on_alive = lambda: beats.append(time.monotonic())
        with patch.object(outbox_module, "IDLE_BEAT_SECONDS", 0.05):
            box.start()
            time.sleep(0.3)
            idle_beats = len(beats)
            self.assertGreaterEqual(idle_beats, 3)  # idle: keeps beating
            release = threading.Event()
            box.submit(lambda: release.wait(5), priority=outbox_module.PRIO_ALERT)
            time.sleep(0.15)
            stuck_at = len(beats)
            time.sleep(0.4)
            self.assertLessEqual(len(beats) - stuck_at, 1)  # inside the send: no beats
            release.set()
            time.sleep(0.3)
            self.assertGreater(len(beats), stuck_at + 1)  # beats again after the send returns

    def test_watchdog_watches_the_outbox_and_catches_a_stuck_send(self):
        clock = [100.0]
        exits = []
        wd = Watchdog(900, exit_fn=exits.append, clock=lambda: clock[0], dump_fn=lambda: None)
        box = outbox_module.Outbox()
        with patch.object(bot, "dc_outbox", box), patch.object(bot.threading, "Thread"):
            bot.start_watchdog(Mock(), wd)
        self.assertIn("outbox", wd._beats)
        def others():
            for name in ("scheduler", "audit", "rpc"):
                wd.beat(name)

        for _ in range(3):  # the outbox thread beats between jobs
            clock[0] += 600
            others()
            box.on_alive()
            self.assertFalse(wd.check())
        for _ in range(2):  # a send that never returns: everything else beats, the outbox does not
            clock[0] += 600
            others()
        self.assertTrue(wd.check())
        self.assertEqual([n for n, _ in wd.stalled()], ["outbox"])


# ---- #3 telemetry without DNS per metric -----------------------------------------------------

class MetricsNoDns(Base):
    def test_200_metrics_cost_no_lookup(self):
        database.add_or_update_peer("peer@example.org", "Peer", 700, fingerprint="AB" * 20)
        peer = database.get_peer("peer@example.org")
        metrics = [{"url": f"https://m{i}.example.org/", "type": "http", "status": "up", "latency_ms": 5,
                    "last_checked": NOW, "name": f"m{i}"} for i in range(200)]
        calls = []
        with patch.object(bot, "_submit_bounded", side_effect=lambda *a, **k: calls.append(a)), \
             patch.object(bot.socket, "getaddrinfo", side_effect=lambda *a, **k: calls.append(a)):
            bot._apply_peer_metrics(peer, {"msg_id": "m1", "metrics": metrics}, "mail")
        self.assertEqual(calls, [])
        self.assertEqual(len(database.get_active_probe_targets()), 200)

    def test_metrics_with_private_literals_are_still_dropped(self):
        database.add_or_update_peer("peer@example.org", "Peer", 700, fingerprint="AB" * 20)
        peer = database.get_peer("peer@example.org")
        metrics = [{"url": "http://10.0.0.1/", "type": "http", "status": "up", "last_checked": NOW},
                   {"url": "https://ok.example.org/", "type": "http", "status": "up", "last_checked": NOW}]
        bot._apply_peer_metrics(peer, {"msg_id": "m2", "metrics": metrics}, "mail")
        self.assertEqual([t["url"] for t in database.get_active_probe_targets()], ["https://ok.example.org/"])


# ---- #4 status apps at scale -----------------------------------------------------------------

class StatusAppsAtScale(Base):
    CHATS = 200
    MONITORS = 3

    def build(self):
        self.rpc = MagicMock()
        self.rpc.get_existing_msg_ids.side_effect = lambda acc, ids: list(ids)
        self.rpc.get_basic_chat_info.side_effect = lambda acc, chat: {"name": f"Chat {chat}"}
        self.rpc.get_chat_contacts.return_value = [1, 2, 3]
        self.client = MagicMock(rpc=self.rpc)
        for chat in range(1000, 1000 + self.CHATS):
            database.get_or_create_chat_token(chat)
            database.set_chat_report_app(chat, "on")
            for m in range(self.MONITORS):
                database.add_resource(chat, f"https://m{m}.chat{chat}.example.org/", f"M{m}", "http")
            state = bot.build_status_state(chat, chat_name=f"Chat {chat}")
            database.set_chat_webxdc(chat, chat * 10, bot.status_state_hash(state), NOW - 600)
            database.set_chat_status_line(chat, chat * 10 + 1, bot._status_line_hash(bot.status_line_text(state)))
            database.set_config(f"webxdc_app_version:{chat}", str(bot.WEBXDC_APP_VERSION))
            database.set_config(f"webxdc_posted_at:{chat}", str(NOW - 3600))
            database.set_config(f"webxdc_update_count:{chat}", "5")
            database.set_config(f"webxdc_full_state_hash:{chat}", bot.status_full_state_hash(state))
            database.set_config(f"webxdc_chat_name:{chat}", f"Chat {chat}")
            database.set_config(f"webxdc_dirty:{chat}", "1")
            database.set_config(f"webxdc_clean:{chat}", "1")

    def run_pass(self, at=NOW):
        with patch.multiple(bot, dc_accid=1, dc_bot_instance=self.client, STATUS_REALTIME_CHATS=set()), \
             patch.object(bot, "queue_status_app") as queue, patch("bot.time.time", return_value=at):
            asyncio.run(bot.push_status_apps())
        return queue

    def test_200_chats_unchanged_cost_a_handful_of_queries_and_one_rpc_call(self):
        self.build()
        connections = self.count_connections()
        queue = self.run_pass()  # first pass after a start: fills the name and member cache
        queue.assert_not_called()
        self.rpc.reset_mock()
        connections.reset_mock()
        queue = self.run_pass(NOW + 30)  # steady state
        queue.assert_not_called()
        self.assertLessEqual(connections.call_count, 6, "database connections per 30 s pass")
        self.assertEqual(self.rpc.get_existing_msg_ids.call_count, 1)
        self.assertEqual(self.rpc.get_basic_chat_info.call_count, 0)
        self.assertEqual(self.rpc.get_chat_contacts.call_count, 0)

    def test_first_pass_is_bounded_by_the_chat_count(self):
        self.build()
        connections = self.count_connections()
        self.run_pass()
        self.assertLessEqual(connections.call_count, 7 * self.CHATS)  # old code: about 13 per chat
        self.assertEqual(self.rpc.get_existing_msg_ids.call_count, 1)
        self.assertLessEqual(self.rpc.get_basic_chat_info.call_count, self.CHATS)

    def test_a_change_in_one_chat_queues_only_that_chat(self):
        self.build()
        self.run_pass()
        with database._writer_transaction() as conn:
            conn.execute("UPDATE resources SET status = 'down' WHERE dc_chat_id = 1005")
        queue = self.run_pass(NOW + 90)
        self.assertEqual([c.args[0] for c in queue.call_args_list], [1005])

    def test_name_and_member_count_are_cached_for_ten_minutes(self):
        self.build()
        self.run_pass()
        first = self.rpc.get_basic_chat_info.call_count
        self.run_pass(NOW + 120)
        self.assertEqual(self.rpc.get_basic_chat_info.call_count, first)
        self.run_pass(NOW + 2 * bot.STATUS_CHAT_INFO_TTL + 1)  # every chat's cache has expired by then
        self.assertEqual(self.rpc.get_basic_chat_info.call_count, 2 * first)

    def test_status_app_and_page_show_redacted_urls(self):
        database.get_or_create_chat_token(7)
        database.add_resource(7, "https://user:pw@example.org/?token=abc", "https://user:pw@example.org/?token=abc", "http")
        state = bot.build_status_state(7)
        blob = json.dumps(state)
        self.assertNotIn("pw@", blob)
        self.assertNotIn("abc", blob)
        page = bot.get_dashboard_html("Chat", database.get_resources(7), 100.0)
        self.assertNotIn("pw@", page)
        self.assertNotIn("token=abc", page)


# ---- #5 admin needs a key and an encrypted message -------------------------------------------
# (the cases are in test_audit4_security.py: test_f02_*)

class AdminCommandsNeedEncryption(Base):
    def test_command_budget_does_not_let_an_unencrypted_message_pass_as_admin(self):
        database.set_admin_email("owner@example.org")
        database.set_admin_fingerprint("AB" * 20)
        client = MagicMock()
        client.rpc.get_contact.return_value.address = "owner@example.org"
        msg = MagicMock(show_padlock=False, from_id=42, chat_id=5)
        with patch("bot._get_contact_fingerprint", return_value="AB" * 20):
            self.assertFalse(bot._is_dc_admin(client, 1, 42, msg=msg))
            msg.show_padlock = True
            self.assertTrue(bot._is_dc_admin(client, 1, 42, msg=msg))


# ---- #6 amplification limits -----------------------------------------------------------------

class AmplificationLimits(Base):
    def test_ten_monitors_of_one_host_per_chat_for_a_normal_sender(self):
        for n in range(10):
            database.add_resource(1, f"https://victim.example.org/p{n}", f"p{n}", "http", added_by="a@x.org", limits=True)
        with self.assertRaisesRegex(ValueError, "of one host per chat"):
            database.add_resource(1, "https://victim.example.org/p10", "p10", "http", added_by="a@x.org", limits=True)
        # another host, another chat and the admin are not affected
        database.add_resource(1, "https://other.example.org/", "o", "http", added_by="a@x.org", limits=True)
        database.add_resource(2, "https://victim.example.org/p0", "p", "http", added_by="a@x.org", limits=True)
        database.add_resource(1, "https://victim.example.org/p10", "p10", "http", added_by="admin@x.org")

    def test_host_limit_counts_ports_and_types_of_one_host(self):
        self.assertEqual(database.target_host("https://Victim.example.org:8443/x"), "victim.example.org")
        self.assertEqual(database.target_host("victim.example.org:25"), "victim.example.org")
        self.assertEqual(database.target_host("[2001:db8::1]:443"), "2001:db8::1")
        self.assertEqual(database.target_host("smtp://victim.example.org:587"), "victim.example.org")

    def test_per_sender_limit_across_chats(self):
        with patch.object(database, "MAX_MONITORS_PER_SENDER", 24):
            for chat in range(3):
                for n in range(8):
                    database.add_resource(chat, f"https://h{n}.example.org/", "n", "http", added_by="A@x.org", limits=True)
            with self.assertRaisesRegex(ValueError, "per sender"):
                database.add_resource(9, "https://new.example.org/", "n", "http", added_by="a@x.org", limits=True)
            database.add_resource(9, "https://new.example.org/", "n", "http", added_by="b@x.org", limits=True)

    def test_existing_monitors_are_never_removed_by_new_limits(self):
        for n in range(30):
            database.add_resource(1, f"https://same.example.org/{n}", "n", "http")
        self.assertEqual(len(database.get_resources(1)), 30)

    def test_probe_only_targets_have_a_per_host_rate(self):
        starts = {}
        urls = [f"https://victim.example.org/{n}" for n in range(200)] + ["https://other.example.org/"]
        allowed = [u for u in urls if bot.probe_host_allowed(starts, u, 1000.0)]
        self.assertEqual(len([u for u in allowed if "victim" in u]), bot.PROBE_ONLY_PER_HOST_PER_MINUTE)
        self.assertIn("https://other.example.org/", allowed)
        self.assertTrue(bot.probe_host_allowed(starts, "https://victim.example.org/x", 1061.0))  # a minute later

    def test_add_command_applies_the_limits_to_non_admins_only(self):
        client = MagicMock()
        client.rpc.get_contact.return_value.address = "user@example.org"
        event = MagicMock()
        event.msg.from_id, event.msg.chat_id, event.msg.show_padlock = 42, 50, True
        sent = []
        with patch.object(bot, "is_safe_target_url", return_value=True), \
             patch.object(bot, "_dc_send_msg_with_stats", side_effect=lambda *a, **k: sent.append(a[3].text)):
            for n in range(11):
                event.payload = f"https://victim.example.org/{n} n{n}"
                bot.add_command(client, 1, event)
        self.assertEqual(len(database.get_resources(50)), 10)
        self.assertIn("of one host per chat", sent[-1])


# ---- #7 per-item reads ------------------------------------------------------------------------

class PerItemReads(Base):
    def test_quorum_context_is_read_once_for_150_failing_targets(self):
        database.add_or_update_peer("p@example.org", "P", 700, fingerprint="AB" * 20)
        group = [{"id": i, "dc_chat_id": 1 + i % 3, "url": f"https://t{i}.example.org/"} for i in range(150)]
        with patch.object(database, "get_all_peers", wraps=database.get_all_peers) as peers, \
             patch.object(database, "get_chat_alert_mode", wraps=database.get_chat_alert_mode) as modes, \
             patch.object(bot, "_filter_peer_shareable_resources", wraps=bot._filter_peer_shareable_resources) as share:
            for resource in group:
                asyncio.run(bot._quorum_resource_ids([resource]))
        self.assertEqual(peers.call_count, 1)
        self.assertLessEqual(modes.call_count, 3)
        self.assertLessEqual(share.call_count, 3)

    def test_quorum_context_follows_a_mode_change_at_once(self):
        database.add_or_update_peer("p@example.org", "P", 700, fingerprint="AB" * 20)
        database.set_config("peer_share_scope", "all")
        r = {"id": 1, "dc_chat_id": 1, "url": "https://t.example.org/"}
        self.assertEqual(asyncio.run(bot._quorum_resource_ids([r])), {1})
        database.set_chat_alert_mode(1, "local")
        self.assertEqual(asyncio.run(bot._quorum_resource_ids([r])), set())

    def test_stale_check_runs_once_an_hour_per_monitor(self):
        database.get_or_create_chat_token(1)
        ids = [database.add_resource(1, f"https://s{i}.example.org/", "s", "http") for i in range(150)]
        bot._stale_checked_at.clear()
        with patch.object(database, "get_resource_by_id", return_value=None) as read:
            for _ in range(5):  # five failed checks in the same hour
                for rid in ids:
                    asyncio.run(bot.check_stale_downtime_notifications({"id": rid}, NOW))
            self.assertEqual(read.call_count, 150)
            for rid in ids:
                asyncio.run(bot.check_stale_downtime_notifications({"id": rid}, NOW + 3601))
            self.assertEqual(read.call_count, 300)

    def test_status_page_reads_peer_measurements_once(self):
        for i in range(300):
            database.add_resource(1, f"https://page{i}.example.org/", f"p{i}", "http")
        resources = database.get_resources(1)
        connections = self.count_connections()
        page = bot.get_dashboard_html("Chat", resources, 100.0)
        self.assertIn("page299.example.org", page)
        self.assertLessEqual(connections.call_count, 3)  # uptimes, peer measurements

    def test_batch_answer_reads_the_ignore_list_once(self):
        targets = [{"id": 0, "url": f"https://b{i}.example.org/", "type": "http", "expected_keyword": None, "family": None}
                   for i in range(100)]
        database.add_ignored_probe_target("https://b5.example.org/")
        with patch.object(bot, "run_single_check", AsyncMock(return_value=(True, None, 10))), \
             patch.object(bot, "_send_peer_check_answer"), patch.object(bot, "run_db", AsyncMock(return_value=["mail"])), \
             patch.object(database, "get_peer_by_chat_id", return_value=None):
            connections = self.count_connections()
            asyncio.run(bot._answer_batch_cross_check(Mock(), 1, 5, "req", targets, 4))
        self.assertLessEqual(connections.call_count, 3)


# ---- #8 writes off the event loop -------------------------------------------------------------

class WritesOffTheLoop(Base):
    def test_peer_activity_write_of_a_check_request_runs_on_the_database_pool(self):
        threads = []
        loop_thread = []

        def note(*args):
            threads.append(threading.current_thread())
            return args[0]

        async def go():
            loop_thread.append(threading.current_thread())
            with patch.object(bot, "_note_peer_check_activity", side_effect=note), \
                 patch.object(bot, "_submit_inbound_probe", side_effect=lambda peer, rid, fn, *a, **k: asyncio.ensure_future(fn())), \
                 patch.object(bot, "_prewarm_target_dns", AsyncMock(return_value=True)), \
                 patch.object(bot, "run_single_check", AsyncMock(return_value=(True, None, 5))), \
                 patch.object(bot, "_send_peer_check_answer"):
                bot.handle_peer_check_req(Mock(), 1, {"email": "p@x.org", "fingerprint": None}, 5,
                                          {"req_id": "r", "url": "https://x.example.org/", "type": "http"})
                await asyncio.sleep(0.2)

        loop = asyncio.new_event_loop()
        with patch.object(bot, "async_event_loop", loop), patch.object(bot, "_resend_cached_probe_answer", return_value=False):
            loop.run_until_complete(go())
        loop.close()
        self.assertTrue(threads, "the activity note must run")
        self.assertNotIn(loop_thread[0], threads)

    def test_held_report_writes_do_not_block_the_caller(self):
        release = threading.Event()
        started = threading.Event()

        def slow_write(*args):
            started.set()
            release.wait(5)

        with patch.object(database, "set_held_report", side_effect=slow_write):
            t0 = time.monotonic()
            bot._db_in_background(database.set_held_report, "u", "n", 1.0, 1)
            self.assertLess(time.monotonic() - t0, 1.0)
            self.assertTrue(started.wait(2))
            release.set()
        bot._held_write_executor.submit(lambda: None).result(5)


# ---- #9 ping baselines ------------------------------------------------------------------------

class PingBaselines(Base):
    def setUp(self):
        super().setUp()
        for name in ("_ping_baseline_cache", "_ping_bad_streaks", "_path_traces"):
            getattr(bot, name).clear()
        for name in ("_ping_baseline_dirty", "_ping_baseline_stored_at"):
            getattr(bot, name, {}).clear()

    def test_1000_addresses_cost_one_write_transaction_and_bounded_memory(self):
        with patch.object(bot, "PING_STATE_MAX", 100):
            writes = []
            real = database.set_ping_baselines
            with patch.object(database, "set_ping_baselines", side_effect=lambda b: (writes.append(len(b)), real(b))), \
                 patch.object(database, "set_ping_baseline", side_effect=lambda *a: writes.append(1)):
                for i in range(1000):
                    bot.note_ping_sample(f"203.0.{i // 250}.{i % 250}", 20 + i % 7, False)
                bot.flush_ping_baselines()
            self.assertLessEqual(len(writes), 1)
            self.assertLessEqual(len(bot._ping_baseline_cache), 100)

    def test_bounded_put_keeps_the_newest(self):
        table = {}
        for i in range(10):
            bot._bounded_put(table, i, i, 4)
        self.assertEqual(list(table), [6, 7, 8, 9])

    def test_cleanup_prunes_old_baselines(self):
        database.set_ping_baselines({"198.51.100.1": 10.0, "198.51.100.2": 11.0})
        with database._writer_transaction() as conn:
            conn.execute("UPDATE ping_baselines SET updated_at = ? WHERE ip = '198.51.100.1'", (int(time.time()) - 31 * 86400,))
        self.assertEqual(database.cleanup_old_records()["ping_baselines"], 1)
        self.assertIsNone(database.get_ping_baseline("198.51.100.1"))
        self.assertEqual(database.get_ping_baseline("198.51.100.2"), 11.0)

    def test_a_steady_baseline_is_restamped_daily(self):
        bot.note_ping_sample("198.51.100.9", 20, False)
        bot.flush_ping_baselines()
        bot._ping_baseline_stored_at["198.51.100.9"] -= 2 * 86400
        bot.note_ping_sample("198.51.100.9", 20, False)  # same value, but the stamp is old
        self.assertIn("198.51.100.9", bot._ping_baseline_dirty)


# ---- #10 user chat trim -----------------------------------------------------------------------

class UserChatTrim(Base):
    def test_trim_runs_hourly_not_every_ten_minutes(self):
        self.assertGreaterEqual(bot.USER_CHAT_TRIM_INTERVAL, 3600)
        self.assertLess(bot.PEER_CHAT_TRIM_INTERVAL, bot.USER_CHAT_TRIM_INTERVAL)


# ---- #11 admin contact negative cache ---------------------------------------------------------

class AdminContactMiss(Base):
    def test_a_missing_admin_key_contact_is_scanned_once_per_five_minutes(self):
        database.set_admin_email("owner@example.org")
        database.set_admin_fingerprint("AB" * 20)
        rpc = MagicMock()
        rpc.get_contact_ids.return_value = list(range(10, 110))
        rpc.get_contact.return_value = {"address": "someone@example.org", "is_key_contact": True}
        rpc.lookup_contact_id_by_addr.return_value = None
        client = MagicMock(rpc=rpc)
        with patch.object(bot.dc_fingerprint, "get_contact_fingerprint", return_value="CD" * 20), \
             patch.object(bot.dc_fingerprint, "get_self_fingerprint", return_value="EF" * 20):
            for _ in range(20):  # twenty 30 s telemetry ticks
                self.assertIsNone(bot._admin_contact_id(client, 1))
            first = rpc.get_contact.call_count
            self.assertLessEqual(first, 250)
            with patch("bot.time.time", return_value=time.time() + bot.ADMIN_CONTACT_MISS_TTL + 1):
                bot._admin_contact_id(client, 1)
            self.assertGreater(rpc.get_contact.call_count, first)
            self.assertLessEqual(rpc.get_contact.call_count, 2 * first)

    def test_a_changed_admin_key_is_looked_up_at_once(self):
        database.set_admin_email("owner@example.org")
        database.set_admin_fingerprint("AB" * 20)
        rpc = MagicMock()
        rpc.get_contact_ids.return_value = [11]
        rpc.get_contact.return_value = {"address": "owner@example.org", "is_key_contact": True}
        rpc.lookup_contact_id_by_addr.return_value = None
        client = MagicMock(rpc=rpc)
        with patch.object(bot.dc_fingerprint, "get_contact_fingerprint", return_value="CD" * 20), \
             patch.object(bot.dc_fingerprint, "get_self_fingerprint", return_value="EF" * 20):
            self.assertIsNone(bot._admin_contact_id(client, 1))
            database.set_admin_fingerprint("CD" * 20)
            self.assertEqual(bot._admin_contact_id(client, 1), 11)


# ---- #13 sync and peer payloads ---------------------------------------------------------------

class SyncAndPayloads(Base):
    def event(self, text):
        client = MagicMock()
        client.rpc.get_contact.return_value.address = "sender@example.org"
        client.rpc.get_basic_chat_info.return_value = {"chat_type": "Group"}
        event = MagicMock()
        event.msg.from_id, event.msg.chat_id, event.msg.is_info = 42, 50, False
        event.msg.show_padlock, event.msg.text = True, text
        return client, event

    def sync_text(self, items):
        return "[UPTIME_BOT_SYNC_DATA]" + json.dumps(items) + "[/UPTIME_BOT_SYNC_DATA]"

    def test_sync_refuses_internal_targets_and_checks_no_dns(self):
        items = [{"url": "http://127.0.0.1/", "type": "http"}, {"url": "http://192.168.1.1/", "type": "http"},
                 {"url": "https://fine.example.org/", "type": "http"}]
        client, event = self.event(self.sync_text(items))
        with patch.object(bot, "_dc_send_msg_with_stats"), \
             patch("socket.getaddrinfo", side_effect=AssertionError("DNS in sync")):
            bot.on_new_message(client, 1, event)
        self.assertEqual([r["url"] for r in database.get_resources(50)], ["https://fine.example.org/"])

    def test_sync_has_the_command_budget(self):
        client, event = self.event(self.sync_text([{"url": "https://fine.example.org/", "type": "http"}]))
        sent = []
        with patch.object(bot, "_dc_send_msg_with_stats", side_effect=lambda *a, **k: sent.append(a[3].text)):
            for _ in range(bot.COMMANDS_PER_MINUTE + 20):
                bot.on_new_message(client, 1, event)
        self.assertEqual(sum("Sync Complete" in t for t in sent), bot.COMMANDS_PER_MINUTE)
        self.assertEqual(sum("Slow down" in t for t in sent), 1)

    def test_sync_applies_the_host_limit(self):
        items = [{"url": f"https://victim.example.org/{n}", "type": "http"} for n in range(50)]
        client, event = self.event(self.sync_text(items))
        with patch.object(bot, "_dc_send_msg_with_stats"):
            bot.on_new_message(client, 1, event)
        self.assertEqual(len(database.get_resources(50)), 10)

    def test_big_hello_and_check_payloads_are_not_parsed(self):
        client, event = self.event("")
        for tag in ("HELLO", "HELLO_ACK", "CHECK_REQ", "CHECK_RESP"):
            event.msg.text = f"[UPTIME_PEER_{tag}]" + "x" * (bot.PEER_SMALL_MAX_BYTES + 1) + f"[/UPTIME_PEER_{tag}]"
            with patch("bot.json.loads") as parse:
                bot.on_new_message(client, 1, event)
            parse.assert_not_called()


# ---- #15 mirrored targets ---------------------------------------------------------------------

class MirroredTargets(Base):
    def target(self, **kw):
        return dict({"url": "https://shared.example.org/", "name": "a", "type": "http", "expected_keyword": "ok"}, **kw)

    def test_a_second_peer_cannot_take_over_a_target(self):
        database.save_probe_targets_batch([self.target()], "a@example.org")
        database.save_probe_targets_batch([self.target(type="tcp", name="b", expected_keyword="evil")], "b@example.org")
        row = database.get_active_probe_targets()[0]
        self.assertEqual((row["source_peer"], row["type"], row["name"], row["expected_keyword"]), ("a@example.org", "http", "a", "ok"))
        database.save_probe_targets_batch([self.target(name="a2")], "a@example.org")  # the owner may update it
        self.assertEqual(database.get_active_probe_targets()[0]["name"], "a2")

    def test_a_target_the_owner_stopped_sending_can_be_taken_over(self):
        with patch.object(database.time, "time", return_value=1_800_000_000):
            database.save_probe_targets_batch([self.target()], "a@example.org")
        with patch.object(database.time, "time", return_value=1_800_000_000 + 2 * 86400):
            database.save_probe_targets_batch([self.target(name="b")], "b@example.org")
            self.assertEqual(database.get_active_probe_targets()[0]["source_peer"], "b@example.org")

    def test_total_cap_over_all_peers(self):
        with patch.object(database, "MAX_PROBE_TARGETS_TOTAL", 300):
            for peer in ("a", "b", "c"):
                database.save_probe_targets_batch(
                    [dict(self.target(), url=f"https://{peer}{i}.example.org/") for i in range(200)], f"{peer}@example.org")
        self.assertEqual(len(database.get_active_probe_targets()), 300)

    def test_cap_follows_the_peer_to_a_new_address(self):
        database.add_or_update_peer("old@example.org", "P", 700, fingerprint="AB" * 20)
        database.save_probe_targets_batch([dict(self.target(), url=f"https://x{i}.example.org/") for i in range(200)], "old@example.org")
        database.bind_peer_identity("old@example.org", new_email="new@example.org")
        database.save_probe_targets_batch([dict(self.target(), url=f"https://y{i}.example.org/") for i in range(50)], "new@example.org")
        self.assertEqual(len(database.get_active_probe_targets()), 200)

    def test_unencrypted_hello_does_not_move_a_known_peers_chat(self):
        database.add_or_update_peer("peer@example.org", "Peer", 700)
        client = MagicMock()
        client.rpc.get_contact.return_value.address = "peer@example.org"
        client.rpc.get_basic_chat_info.return_value = {"chat_type": "Single"}
        event = MagicMock()
        event.msg.from_id, event.msg.chat_id, event.msg.is_info, event.msg.show_padlock = 42, 999, False, False
        event.msg.text = '[UPTIME_PEER_HELLO]{"node_name": "Peer"}[/UPTIME_PEER_HELLO]'
        with patch.object(bot, "peer_send"), patch.object(bot, "_get_self_addr", return_value="me@example.org"):
            bot.on_new_message(client, 1, event)
        self.assertEqual(database.get_peer("peer@example.org")["chat_id"], 700)


# ---- review of PR #5 ---------------------------------------------------------------------------

class RequestersGetResults(Base):
    URL = "https://shared.example.org/"

    def target(self, url=None, **kw):
        return dict({"url": url or self.URL, "name": "n", "type": "http", "expected_keyword": None}, **kw)

    def test_two_peers_alternating_the_same_url_both_get_results(self):
        for _ in range(3):
            database.save_probe_targets_batch([self.target()], "a@example.org")
            database.save_probe_targets_batch([self.target()], "b@example.org")
        self.assertEqual(sorted(database.get_probe_requesters()[self.URL]), ["a@example.org", "b@example.org"])
        self.assertEqual(len(database.get_active_probe_targets()), 1)

    def test_second_peer_cannot_change_settings_or_squat_after_the_owner_stops(self):
        """A sends once and stops; B keeps sending every 2 h. B's settings take over once A has been silent for
        a day, not before and not never (B's sends keep the target alive but must not keep A's ownership alive)."""
        t0 = 1_800_000_000
        owner = []

        def send(peer, at, keyword):
            with patch.object(database.time, "time", return_value=at):
                database.save_probe_targets_batch([self.target(expected_keyword=keyword)], peer)
                row = database.get_active_probe_targets()[0]
            return row["source_peer"], row["expected_keyword"]

        self.assertEqual(send("a@example.org", t0, "evil"), ("a@example.org", "evil"))
        for hours in range(2, 73, 2):  # B every 2 h for 3 days, A silent
            owner.append((hours, send("b@example.org", t0 + hours * 3600, "ok")))
        before = [o for h, o in owner if h <= 24]
        after = [o for h, o in owner if h > 24]
        self.assertTrue(all(o == ("a@example.org", "evil") for o in before), before)  # still A's settings within the day
        self.assertEqual(after[0], ("b@example.org", "ok"))  # first B send after A was silent for more than a day
        self.assertTrue(all(o == ("b@example.org", "ok") for o in after))
        with patch.object(database.time, "time", return_value=t0 + 72 * 3600):
            self.assertEqual(database.get_probe_requesters()[self.URL], ["b@example.org"])

    def test_the_owner_keeps_its_settings_while_it_still_asks(self):
        t0 = 1_800_000_000
        with patch.object(database.time, "time", return_value=t0):
            database.save_probe_targets_batch([self.target(expected_keyword="ok")], "a@example.org")
        for hours in range(2, 73, 2):
            for peer, keyword in (("a@example.org", "ok"), ("b@example.org", "evil")):
                with patch.object(database.time, "time", return_value=t0 + hours * 3600):
                    database.save_probe_targets_batch([self.target(expected_keyword=keyword)], peer)
        with patch.object(database.time, "time", return_value=t0 + 72 * 3600):
            row = database.get_active_probe_targets()[0]
        self.assertEqual((row["source_peer"], row["expected_keyword"]), ("a@example.org", "ok"))

    def test_cap_counts_per_requester_and_shared_urls_cost_no_total_slot(self):
        urls = [f"https://u{i}.example.org/" for i in range(200)]
        database.save_probe_targets_batch([self.target(u) for u in urls], "a@example.org")
        database.save_probe_targets_batch([self.target(u) for u in urls], "b@example.org")  # same 200 urls
        database.save_probe_targets_batch([self.target("https://extra.example.org/")], "b@example.org")  # 201st for b
        self.assertEqual(len(database.get_active_probe_targets()), 200)
        self.assertEqual(sum("b@example.org" in v for v in database.get_probe_requesters().values()), 200)
        with patch.object(database, "MAX_PROBE_TARGETS_TOTAL", 200):
            database.save_probe_targets_batch([self.target("https://over.example.org/")], "c@example.org")
            database.save_probe_targets_batch([self.target(urls[0])], "c@example.org")  # known url: no slot needed
        self.assertEqual(len(database.get_active_probe_targets()), 200)
        self.assertIn("c@example.org", database.get_probe_requesters()[urls[0]])

    def test_removing_a_peer_keeps_targets_another_peer_asked_for(self):
        database.add_or_update_peer("a@example.org", "A", 701)
        database.add_or_update_peer("b@example.org", "B", 702)
        database.save_probe_targets_batch([self.target(), self.target("https://only-a.example.org/")], "a@example.org")
        database.save_probe_targets_batch([self.target()], "b@example.org")
        database.remove_peer("a@example.org")
        rows = {r["url"]: r["source_peer"] for r in database.get_active_probe_targets()}
        self.assertEqual(rows, {self.URL: "b@example.org"})

    def test_requesters_follow_a_peer_to_a_new_address(self):
        database.add_or_update_peer("old@example.org", "P", 700, fingerprint="AB" * 20)
        database.save_probe_targets_batch([self.target()], "old@example.org")
        database.bind_peer_identity("old@example.org", new_email="new@example.org")
        self.assertEqual(database.get_probe_requesters()[self.URL], ["new@example.org"])

    def test_migration_from_a_3_0_9_database_makes_the_owner_the_first_requester(self):
        database.save_probe_targets_batch([self.target()], "a@example.org")
        with database._writer_transaction() as conn:
            conn.execute("DROP TABLE probe_target_requesters")  # a 3.0.9 database has no such table
        database.close_db()
        database.init_db()
        self.assertEqual(database.get_probe_requesters(), {self.URL: ["a@example.org"]})
        database.init_db()  # idempotent
        self.assertEqual(database.get_probe_requesters(), {self.URL: ["a@example.org"]})

    def test_telemetry_pass_reads_requesters_once_for_150_targets_and_8_peers(self):
        peers = [f"p{i}@example.org" for i in range(8)]
        for i, email in enumerate(peers):
            database.add_or_update_peer(email, f"P{i}", 800 + i)
        urls = [f"https://t{i}.example.org/" for i in range(150)]
        for i, email in enumerate(peers):  # every peer asks for 100 urls; each url has about 5 requesters
            database.save_probe_targets_batch([self.target(urls[(i * 17 + k) % 150]) for k in range(100)], email)
        sent = {}
        connections = self.count_connections()
        bot._telemetry_sent_at.clear()
        with patch.object(bot, "dc_bot_instance", MagicMock()), patch.object(bot, "dc_accid", 1), \
             patch("bot._get_self_addr", return_value="me@example.org"), \
             patch("bot._resolve_peer_chat_id", AsyncMock(side_effect=lambda p: p["chat_id"])), \
             patch.object(database, "get_probe_requesters", wraps=database.get_probe_requesters) as read, \
             patch("bot._dc_send_msg_with_stats", side_effect=lambda b, a, chat, m, **kw: sent.__setitem__(chat, m.text)):
            asyncio.run(bot.broadcast_telemetry_to_peers())
        self.assertEqual(read.call_count, 1)
        self.assertLessEqual(connections.call_count, 8)  # not one per target or per peer
        self.assertEqual(sorted(sent), [800 + i for i in range(8)])
        for i, text in sent.items():
            got = {m["url"] for m in json.loads(text.split("\n")[1])["metrics"]}
            want = {urls[((i - 800) * 17 + k) % 150] for k in range(100)}
            self.assertEqual(got, want)


class StatusAppsOverSeveralCacheLifetimes(StatusAppsAtScale):
    """200 unchanged chats over 25 minutes of 30 s passes (more than the longest name cache life of 20 min): the
    expiries of the name and member caches must not make an expensive pass (3.1.0 as first pushed built a full
    state for every expired chat, in clusters: peaks of about 450 connections and 210 RPC calls)."""

    def build(self):
        super().build()
        # Real chats were last sent at different times; their full-state refreshes (30 min after the send) spread too
        with database._writer_transaction() as conn:
            for chat in range(1000, 1000 + self.CHATS):
                conn.execute("UPDATE chats SET webxdc_last_sent_at = ? WHERE dc_chat_id = ?",
                             (NOW - 60 - (chat * 7) % 1200, chat))

    def test_connections_and_rpc_calls_per_pass_stay_flat(self):
        self.build()
        connections = self.count_connections()
        self.run_pass()
        peak_connections = peak_rpc = total_connections = passes = 0
        for step in range(1, 51):
            self.rpc.reset_mock()
            connections.reset_mock()
            queue = self.run_pass(NOW + 30 * step)
            queue.assert_not_called()
            rpc = sum(len(c.call_args_list) for c in (self.rpc.get_existing_msg_ids, self.rpc.get_basic_chat_info,
                                                      self.rpc.get_chat_contacts))
            peak_connections = max(peak_connections, connections.call_count)
            peak_rpc = max(peak_rpc, rpc)
            total_connections += connections.call_count
            passes += 1
        # Each chat is evaluated in full once per 30 min (about 4 connections), at its own time: 200 chats
        # give about 13 connections per pass on average; the old name cache clustered 450 into one pass
        self.assertLessEqual(peak_connections, 60, "peak database connections in one pass")
        self.assertLessEqual(peak_rpc, 61, "peak RPC calls in one pass")
        self.assertLessEqual(total_connections / passes, 20, "average connections per pass")

    def test_a_rename_found_by_the_cache_refresh_still_builds_the_state(self):
        self.build()
        self.run_pass()
        self.rpc.get_basic_chat_info.side_effect = lambda acc, chat: {"name": f"Renamed {chat}"}
        queue = self.run_pass(NOW + 2 * bot.STATUS_CHAT_INFO_TTL + 60)  # every cache has expired
        self.assertEqual(database.get_config("webxdc_chat_name:1005"), "Renamed 1005")
        self.assertEqual(len(queue.call_args_list), self.CHATS)  # the new name changes the state of every chat


class StatusAppsOldLastSend(StatusAppsAtScale):
    """The chat was last sent long ago and nothing changed: a full state is built once per refresh period,
    not on every 30 s pass (3.1.0 as first released did it every pass)."""

    def build(self):
        super().build()
        for chat in range(1000, 1000 + self.CHATS):
            with database._writer_transaction() as conn:
                conn.execute("UPDATE chats SET webxdc_last_sent_at = ? WHERE dc_chat_id = ?", (NOW - 4000, chat))

    def test_200_chats_unchanged_cost_a_handful_of_queries_and_one_rpc_call(self):
        self.build()
        connections = self.count_connections()
        self.run_pass()
        for step in range(1, 5):  # the next passes, 30 s apart, inside the refresh period
            self.rpc.reset_mock()
            connections.reset_mock()
            queue = self.run_pass(NOW + 30 * step)
            queue.assert_not_called()
            self.assertLessEqual(connections.call_count, 6, f"pass {step}")
            self.assertEqual(self.rpc.get_basic_chat_info.call_count, 0)
        connections.reset_mock()
        self.run_pass(NOW + bot.STATUS_REFRESH_SECONDS + bot.STATUS_CHAT_INFO_TTL + 60)  # evaluated again by then
        self.assertGreater(connections.call_count, 6)


class BatchPayloadsNeedAVerifiedSender(Base):
    def event(self, tag, size, padlock=True):
        client = MagicMock()
        client.rpc.get_contact.return_value.address = "stranger@example.org"
        client.rpc.get_basic_chat_info.return_value = {"chat_type": "Single"}
        event = MagicMock()
        event.msg.from_id, event.msg.chat_id, event.msg.is_info, event.msg.show_padlock = 42, 50, False, padlock
        event.msg.text = f"[UPTIME_PEER_{tag}]" + "[0]," * (size // 4) + f"[/UPTIME_PEER_{tag}]"
        return client, event

    def test_unverified_sender_big_batch_is_not_parsed(self):
        for tag in ("CHECK_BATCH_REQ", "CHECK_BATCH_RESP"):
            client, event = self.event(tag, 3 * 1024 * 1024)
            with patch("bot.json.loads") as parse:
                bot.on_new_message(client, 1, event)
            parse.assert_not_called()

    def test_oversize_batch_from_a_peer_is_not_parsed_either(self):
        database.add_or_update_peer("stranger@example.org", "S", 50)
        for tag in ("CHECK_BATCH_REQ", "CHECK_BATCH_RESP"):
            client, event = self.event(tag, bot.PEER_BATCH_MAX_BYTES + 1000)
            with patch("bot.json.loads") as parse:
                bot.on_new_message(client, 1, event)
            parse.assert_not_called()


class AdminBindNotice(Base):
    def test_notice_also_goes_to_the_stored_admin_chat_and_is_logged_as_error(self):
        database.set_admin_email("owner@example.org")
        database.set_config("admin_chat_id", "777")
        client = MagicMock()
        client.rpc.get_contact.return_value.address = "owner@example.org"
        msg = MagicMock(show_padlock=True, from_id=42, chat_id=50)
        with patch("bot._get_contact_fingerprint", return_value="AB" * 20), \
             patch.object(bot, "_dc_send_msg_with_stats") as send, self.assertLogs(bot.logger, level="ERROR") as logs:
            self.assertTrue(bot._is_dc_admin(client, 1, 42, msg=msg))
        self.assertEqual(sorted(c.args[2] for c in send.call_args_list), [50, 777])
        self.assertIn("owner@example.org", "\n".join(logs.output))


class UnencryptedAckDoesNotMoveChat(Base):
    def test_hello_ack_without_padlock_keeps_the_peers_chat(self):
        database.add_or_update_peer("peer@example.org", "Peer", 700)
        client = MagicMock()
        client.rpc.get_contact.return_value.address = "peer@example.org"
        client.rpc.get_basic_chat_info.return_value = {"chat_type": "Single"}
        event = MagicMock()
        event.msg.from_id, event.msg.chat_id, event.msg.is_info, event.msg.show_padlock = 42, 999, False, False
        event.msg.text = '[UPTIME_PEER_HELLO_ACK]{"node_name": "Peer"}[/UPTIME_PEER_HELLO_ACK]'
        bot.on_new_message(client, 1, event)
        self.assertEqual(database.get_peer("peer@example.org")["chat_id"], 700)


class PingBaselineThreading(Base):
    def setUp(self):
        super().setUp()
        for name in ("_ping_baseline_cache", "_ping_baseline_dirty", "_ping_baseline_stored_at"):
            getattr(bot, name).clear()

    def test_cache_miss_reads_off_the_loop_and_the_cache_is_written_on_it(self):
        threads = []
        database.set_ping_baselines({"198.51.100.5": 12.0})
        real = database.get_ping_baseline

        async def go():
            loop_thread = threading.current_thread()
            with patch.object(database, "get_ping_baseline", side_effect=lambda ip: (threads.append(threading.current_thread()), real(ip))[1]):
                self.assertTrue(await bot._load_ping_baseline("198.51.100.5"))
                bot.note_ping_sample("198.51.100.5", 12, False)  # hit: no read at all
            return loop_thread

        loop_thread = asyncio.run(go())
        self.assertEqual(len(threads), 1)
        self.assertNotEqual(threads[0], loop_thread)
        self.assertEqual(bot._ping_baseline_cache["198.51.100.5"], 12.0)

    def test_failed_read_is_not_cached_and_does_not_teach_the_baseline(self):
        with patch.object(database, "get_ping_baseline", side_effect=RuntimeError("busy")):
            self.assertFalse(asyncio.run(bot._load_ping_baseline("198.51.100.6")))
        self.assertNotIn("198.51.100.6", bot._ping_baseline_cache)

    def test_a_value_written_while_the_batch_is_stored_is_not_lost(self):
        bot.note_ping_sample("198.51.100.7", 20, False)
        batch = bot.take_dirty_ping_baselines()
        bot.note_ping_sample("198.51.100.8", 30, False)  # arrives while `batch` is being written
        bot.store_ping_baselines(batch)
        self.assertIn("198.51.100.8", bot._ping_baseline_dirty)
        self.assertEqual(database.get_ping_baseline("198.51.100.7"), 20.0)


class Release(Base):
    def test_version_has_a_changelog_section(self):
        self.assertEqual(bot.VERSION, "3.1.0")
        self.assertIn("## [3.1.0]", (Path(__file__).resolve().parents[1] / "CHANGELOG.md").read_text())


if __name__ == "__main__":
    unittest.main()
