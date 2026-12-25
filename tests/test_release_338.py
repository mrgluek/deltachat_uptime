"""3.3.8: limits and defaults around commands, targets, the status app, web images, data access and deploys."""
import concurrent.futures
import json
import logging
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import bot
import database
import outbox
from outbox import PRIO_ALERT, PRIO_PEER, PRIO_REPLY, PRIO_TELEMETRY, PRIO_UPDATE

ROOT = Path(__file__).resolve().parents[1]
FP_A = "AA" * 20
FP_B = "BB" * 20


class DbCase(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.directory = Path(directory)
        database.close_db()
        self.enterContext(patch.object(database, "DB_PATH", str(self.directory / "uptime.db")))
        self.addCleanup(database.close_db)
        database.init_db()
        self.client = MagicMock()
        self.send = self.enterContext(patch.object(bot, "_dc_send_msg_with_stats"))
        for state in (bot._command_windows, bot._command_warnings, bot._chat_ping_anti_spam, bot._rate_limits):
            state.clear()

    def event(self, payload="", chat_id=50, from_id=42, text="", **extra):
        msg = SimpleNamespace(is_info=False, from_id=from_id, chat_id=chat_id, show_padlock=True, text=text, **extra)
        return SimpleNamespace(payload=payload, msg=msg)

    def replies(self):
        return [c.args[3].text for c in self.send.call_args_list]

    def count_connections(self):
        opened = []
        real = database._connect
        self.enterContext(patch.object(database, "_connect", side_effect=lambda *a, **kw: opened.append(1) or real(*a, **kw)))
        return opened


class TestBlockedAddresses(DbCase):
    def test_nothing_extra_is_blocked_by_default(self):
        self.assertEqual(bot.BLOCKED_ADDRESSES, ())
        self.assertTrue(bot.is_safe_target_url("http://93.184.215.14:8081/", "http"))

    def test_listed_addresses_and_networks_are_refused(self):
        with patch.object(bot, "BLOCKED_ADDRESSES", bot._parse_blocked_addresses("93.184.215.14, [2606:4700::]/32,junk")):
            self.assertFalse(bot.is_safe_target_url("http://93.184.215.14:8081/", "http"))
            self.assertFalse(bot.is_safe_target_url("93.184.215.14:5432", "tcp"))
            self.assertFalse(bot.is_safe_target_url("[2606:4700::1111]:443", "tcp"))
            self.assertFalse(bot.is_safe_target_url("http://[::ffff:93.184.215.14]/", "http"))
            with self.assertRaises(bot.BlockedAddressError):  # a name that resolves there, checked at connect time
                bot._validated_ips("own.example.org", ["93.184.215.14"])
            self.assertTrue(bot.is_safe_target_url("http://93.184.215.15/", "http"))


class TestNumericAndScopedHosts(unittest.TestCase):
    def test_numeric_spellings_of_an_address_are_refused(self):
        for url, kind in (("http://2130706433/", "http"), ("http://0x7f000001/", "http"), ("http://127.1/", "http"),
                          ("http://017700000001/", "http"), ("2130706433:80", "tcp"), ("127.1", "ping")):
            with self.subTest(url=url):
                self.assertFalse(bot.is_safe_target_url(url, kind, resolve_dns=False))
        for url in ("http://93.184.215.14/", "http://10.example.org/", "http://0x.example.org/"):
            with self.subTest(url=url):
                self.assertTrue(bot.is_safe_target_url(url, "http", resolve_dns=False))

    def test_scope_ids_are_not_addresses(self):
        for target in ("[2606:4700::1111%1]:443", "[2606:4700::1111%eth0]", "2606:4700::1111%2",
                       "smtp://[2606:4700::1111%1]:25", "imaps://[2606:4700::1111%1]"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                bot.parse_target(target)
        self.assertFalse(bot.is_safe_target_url("http://[2606:4700::1111%251]/", "http", resolve_dns=False))
        self.assertEqual(bot.parse_target("[2606:4700::1111]:443"), ("tcp", "[2606:4700::1111]:443"))


class TestCommandBudgets(DbCase):
    def setUp(self):
        super().setUp()
        self.enterContext(patch.object(bot, "_is_dc_admin", return_value=False))

    def test_all_senders_together_have_a_budget(self):
        self.assertEqual(bot.COMMANDS_PER_MINUTE_TOTAL, 60)
        self.enterContext(patch.object(bot, "_sender_key", side_effect=lambda b, a, msg: f"key{msg.from_id}", create=True))
        calls = []
        handler = bot.command_budget(lambda b, a, e: calls.append(e.msg.from_id))
        with patch.object(bot.time, "monotonic", return_value=1000.0) as clock:
            for sender in range(10):
                for _ in range(30):
                    handler(self.client, 1, self.event(chat_id=sender, from_id=sender))
            self.assertEqual(len(calls), 60)
            self.assertEqual(self.replies(), [])  # refused for the total: no reply is spent on it
            with patch.object(bot, "_is_dc_admin", return_value=True):
                handler(self.client, 1, self.event(chat_id=99, from_id=99))
            self.assertEqual(len(calls), 61)
            clock.return_value = 1060.0
            handler(self.client, 1, self.event(chat_id=50, from_id=50))
            self.assertEqual(len(calls), 62)

    def keys(self, by_contact):
        """Real identification over stubbed core answers: contact id -> key fingerprint."""
        self.enterContext(patch.object(bot, "_get_contact_fingerprint",
                                       side_effect=lambda b, a, c, contact=None: by_contact.get(c)))
        self.enterContext(patch.object(bot, "_monitor_sender_address", return_value=None))

    def run_commands(self, handler, calls, count, **event):
        before = len(calls)
        for _ in range(count):
            handler(self.client, 1, self.event(**event))
        return len(calls) - before

    def test_one_person_cannot_use_up_the_total(self):
        self.assertEqual(bot.COMMANDS_PER_SENDER_PER_MINUTE, 40)
        self.assertLess(bot.COMMANDS_PER_SENDER_PER_MINUTE, bot.COMMANDS_PER_MINUTE_TOTAL)
        self.keys({42: FP_A, 43: FP_A, 44: FP_B})
        calls = []
        handler = bot.command_budget(lambda b, a, e: calls.append(1))
        with patch.object(bot.time, "monotonic", return_value=1000.0) as clock:
            self.assertEqual(self.run_commands(handler, calls, 30, chat_id=1, from_id=42), 30)
            self.assertEqual(self.run_commands(handler, calls, 30, chat_id=2, from_id=43), 10)  # the same key
            for chat in range(3, 30):
                self.assertEqual(self.run_commands(handler, calls, 1, chat_id=chat, from_id=42), 0)
            self.assertEqual([r for r in self.replies() if "over all chats" in r],
                             ["Slow down: at most 40 commands per minute per person over all chats."])
            self.assertEqual(self.run_commands(handler, calls, 30, chat_id=2, from_id=44), 20)  # what is left
            clock.return_value = 1060.0
            self.assertEqual(self.run_commands(handler, calls, 1, chat_id=1, from_id=42), 1)

    def test_the_chat_limit_follows_the_key_not_the_contact(self):
        self.keys({42: FP_A, 43: FP_A})
        calls = []
        handler = bot.command_budget(lambda b, a, e: calls.append(1))
        self.assertEqual(self.run_commands(handler, calls, 20, chat_id=1, from_id=42), 20)
        self.assertEqual(self.run_commands(handler, calls, 20, chat_id=1, from_id=43), 10)
        self.assertIn("per sender in this chat", self.replies()[-1])

    def test_senders_without_an_identity_share_one_budget(self):
        self.keys({})
        calls = []
        handler = bot.command_budget(lambda b, a, e: calls.append(1))
        for chat in range(50):
            handler(self.client, 1, self.event(chat_id=chat, from_id=100 + chat))
        self.assertEqual(len(calls), bot.COMMANDS_PER_SENDER_PER_MINUTE)

    def test_ping_budget_follows_the_key_over_chats(self):
        self.assertEqual(bot.PINGS_PER_SENDER_PER_MINUTE, 8)
        self.enterContext(patch.object(bot, "_ping_sender_windows", type(bot._command_windows)()))
        self.enterContext(patch.object(bot, "_monitor_sender_address", return_value="someone@example.org"))
        keys = {42: FP_A, 43: FP_A, 44: FP_B}  # two contacts, one key
        self.enterContext(patch.object(bot, "_get_contact_fingerprint",
                                       side_effect=lambda b, a, c, contact=None: keys[c]))
        parsed = self.enterContext(patch.object(bot, "parse_target", side_effect=ValueError("stop here")))
        for chat in range(8):
            bot.ping_command(self.client, 1, self.event("example.org", chat_id=chat, from_id=42 + chat % 2))
        self.assertEqual(parsed.call_count, 8)
        bot.ping_command(self.client, 1, self.event("example.org", chat_id=100, from_id=43))
        self.assertEqual(parsed.call_count, 8)
        self.assertIn("per person", self.replies()[-1])
        bot.ping_command(self.client, 1, self.event("example.org", chat_id=101, from_id=44))
        self.assertEqual(parsed.call_count, 9)

    def test_admin_is_not_held_by_the_total_of_monitors(self):
        with patch.object(database, "MAX_MONITORS_TOTAL", 2):
            for n in range(2):
                database.add_resource(1, f"https://h{n}.example.org/", "n", "http", added_by="a@x.org", limits=True)
            with self.assertRaises(database.MonitorLimitError):
                database.add_resource(2, "https://new.example.org/", "n", "http", added_by="a@x.org", limits=True)
            self.assertIsNotNone(database.add_resource(2, "https://admin.example.org/", "n", "http"))


class TestOutboxReserve(unittest.TestCase):
    def drain(self, ob, count):
        sent = []
        for _ in range(count):
            with ob._cond:
                job = ob._next_job()
            ob._run(job)
            sent.append(job.label)
        return sent

    def queue(self, **kwargs):
        now = [1000.0]
        ob = outbox.Outbox(rate_per_minute=60, burst=10_000, clock=lambda: now[0], **kwargs)
        ob._thread = object()
        return ob, now

    def test_replies_leave_a_third_to_peers_and_telemetry(self):
        ob, _ = self.queue()
        for n in range(1500):
            ob.submit(lambda: None, priority=PRIO_REPLY, label="reply")
        for n in range(8):
            ob.submit(lambda: None, priority=PRIO_PEER, label="peer")
        ob.submit(lambda: None, priority=PRIO_TELEMETRY, label="telemetry")
        ob.submit(lambda: None, priority=PRIO_ALERT, label="alert")
        sent = self.drain(ob, 30)
        self.assertEqual(sent[0], "alert")
        self.assertEqual(sent[1:4], ["reply", "reply", "peer"])
        self.assertEqual(sent.count("peer"), 8)
        self.assertEqual(sent.count("telemetry"), 1)
        self.assertEqual(ob.waiting(), {"reply": 1500 - 20})

    def test_alerts_stay_first_and_expired_peer_jobs_are_not_sent(self):
        ob, now = self.queue()
        stale = ob.submit(lambda: "late", priority=PRIO_PEER, label="stale", expires_in=5)
        for n in range(4):
            ob.submit(lambda: None, priority=PRIO_UPDATE, label="update")
        now[0] += 10
        self.assertEqual(self.drain(ob, 4), ["update"] * 4)
        ob.submit(lambda: None, priority=PRIO_ALERT, label="alert")
        ob.submit(lambda: None, priority=PRIO_REPLY, label="reply")
        self.assertEqual(self.drain(ob, 2), ["alert", "reply"])
        with ob._cond:
            ob._heap = [e for e in ob._heap if not e[2].done]
        self.assertFalse(stale.done() and stale.result() == "late")


class TestRealtimeFrames(DbCase):
    CHATS = 1000

    def setUp(self):
        super().setUp()
        self.rpc = self.client.rpc
        with database._writer_transaction() as conn:
            conn.executemany("INSERT INTO chats (dc_chat_id, token, webxdc_msg_id) VALUES (?, ?, ?)",
                             [(c, f"token{c:07d}", 10_000 + c) for c in range(1, self.CHATS + 1)])
            conn.executemany("INSERT INTO config (key, value) VALUES (?, ?)",
                             [(f"report_{kind}:{c}", "on") for c in range(1, self.CHATS + 1) for kind in ("app", "live")])
        database.add_resource(1, "https://example.org", "Example", "http")
        self.enterContext(patch.object(bot, "STATUS_REALTIME_CHATS", set()))
        self.enterContext(patch.object(bot, "_realtime_channels", {}))
        self.enterContext(patch.object(bot, "_realtime_targets", None, create=True))
        self.enterContext(patch.object(bot, "_realtime_buckets", type(bot._command_windows)(), create=True))
        self.enterContext(patch.object(bot, "dc_bot_instance", self.client))
        self.enterContext(patch.object(bot, "dc_accid", 1))

    def frame(self, msg_id, kind="hello"):
        class Event(dict):
            kind = "WebxdcRealtimeData"
        bot.on_status_realtime(self.client, 1, Event(msg_id=msg_id, data=list(json.dumps({"t": kind}).encode())))

    def test_the_target_map_is_one_statement_for_any_number_of_chats(self):
        opened = self.count_connections()
        targets = database.get_status_realtime_targets()
        self.assertEqual((len(targets), len(opened)), (self.CHATS, 1))
        database.add_or_update_peer("peer@example.org", "Peer", 7, 1)
        database.set_chat_report_app(8, "off")
        database.set_chat_report_live(9, "off")
        targets = database.get_status_realtime_targets()
        self.assertEqual(sorted(set(range(1, 11)) - set(targets.values())), [7, 8, 9])
        self.assertEqual(database.get_status_realtime_targets([8, 9])[10_008], 8)

    def test_a_flood_of_frames_costs_one_state_and_a_bounded_number_of_reads(self):
        opened = self.count_connections()
        builds = []
        real = bot.build_status_state
        with patch.object(bot, "build_status_state", side_effect=lambda chat: builds.append(chat) or real(chat)):
            started = time.monotonic()
            for _ in range(2000):
                self.frame(10_001)
        self.assertLess(time.monotonic() - started, bot.REALTIME_REPLY_GAP)
        self.assertEqual(builds, [1])
        self.assertEqual(self.rpc.send_webxdc_realtime_data.call_count, 1)
        self.assertLess(len(opened), 15)  # the map and one state build, not three reads a chat a frame

    def test_frames_of_unknown_messages_do_not_read_the_database_each(self):
        self.frame(1)
        opened = self.count_connections()
        for msg_id in range(2000):
            self.frame(msg_id)
        self.assertEqual(len(opened), 0)
        self.assertLessEqual(len(bot._realtime_buckets), bot._REALTIME_BUCKETS_MAX)

    def test_each_app_message_has_a_frame_budget(self):
        self.assertEqual((bot.REALTIME_FRAME_BURST, bot.REALTIME_FRAMES_PER_SECOND), (20, 2.0))
        with patch.object(bot.time, "monotonic", return_value=500.0) as clock, \
                patch.object(bot, "_realtime_chat_for_msg", return_value=None) as looked_up:
            for _ in range(200):
                self.frame(10_001, "ping")
            self.assertEqual(looked_up.call_count, 20)  # over the budget a frame is dropped before any lookup
            self.frame(10_002, "ping")
            self.assertEqual(looked_up.call_count, 21)
            clock.return_value = 501.0
            for _ in range(200):
                self.frame(10_001, "ping")
            self.assertEqual(looked_up.call_count, 23)

    def test_a_new_app_message_is_known_at_once(self):
        self.enterContext(patch.object(bot, "build_status_xdc", return_value="status.xdc"))
        self.enterContext(patch.object(bot, "dc_outbox", MagicMock()))
        self.rpc.get_existing_msg_ids.return_value = []   # the old app message is gone: a new one is posted
        self.rpc.send_msg.return_value = 77_000
        joined = self.enterContext(patch.object(bot, "_realtime_join"))
        with patch.object(bot.time, "monotonic", return_value=500.0):
            self.frame(10_001)
            self.assertEqual(joined.call_count, 1)
            bot._deliver_status_app(1, self.client, 1)
            self.assertEqual(database.get_chat_webxdc(1)["webxdc_msg_id"], 77_000)
            self.frame(10_001)
            self.assertEqual(joined.call_count, 1)  # the replaced app is not answered from the old map
            self.frame(77_000)
            self.assertEqual(joined.call_count, 2)

    def test_switching_the_app_or_live_updates_off_and_on_applies_at_once(self):
        self.enterContext(patch.object(bot, "_is_dc_admin", return_value=True))
        self.enterContext(patch.object(bot, "queue_status_app"))
        joined = self.enterContext(patch.object(bot, "_realtime_join"))
        with patch.object(bot.time, "monotonic", return_value=500.0):
            self.frame(10_001)
            expected = 1
            for what in ("live", "app"):
                bot.report_command(self.client, 1, self.event(f"{what} off", chat_id=1))
                self.frame(10_001)
                self.assertEqual(joined.call_count, expected, what)
                bot.report_command(self.client, 1, self.event(f"{what} on", chat_id=1))
                self.frame(10_001)
                expected += 1
                self.assertEqual(joined.call_count, expected, what)

    def test_pongs_are_spaced(self):
        self.frame(10_001)
        self.rpc.send_webxdc_realtime_data.reset_mock()
        for _ in range(15):
            self.frame(10_001, "ping")
        self.assertEqual(self.rpc.send_webxdc_realtime_data.call_count, 1)


class TestQrImages(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        bot._rate_limits.clear()
        self.enterContext(patch.object(bot, "get_bot_invite_link", return_value="https://i.delta.chat/#A"))
        self.enterContext(patch.object(bot, "_qr_images", {}, create=True))

    async def test_built_once_and_rate_limited(self):
        import qrcode
        request = MagicMock(remote="203.0.113.5", headers={})
        real = qrcode.QRCode.make
        built = []
        with patch.object(qrcode.QRCode, "make", lambda self, *a, **kw: built.append(1) or real(self, *a, **kw)):
            answers = [await bot.handle_qr_png(request) for _ in range(30)]
            answers += [await bot.handle_qr_svg(request) for _ in range(31)]
        self.assertEqual(len(built), 2)
        self.assertEqual([a.status for a in answers], [200] * 60 + [429])
        self.assertEqual(answers[0].content_type, "image/png")
        self.assertEqual(answers[30].content_type, "image/svg+xml")


class TestAdminClaim(DbCase):
    def setUp(self):
        super().setUp()
        self.enterContext(patch.object(bot, "_is_dc_admin", return_value=False))
        self.enterContext(patch.object(bot, "_get_contact_fingerprint", return_value=FP_A))
        self.client.rpc.get_contact.return_value = SimpleNamespace(address="owner@example.org")

    def test_open_claim_is_the_default(self):
        self.assertFalse(bot.INITADMIN_REQUIRE_CODE)
        bot.initadmin_command(self.client, 1, self.event())
        self.assertEqual(database.get_admin_fingerprint(), FP_A)

    def test_with_the_setting_only_the_code_from_the_log_claims(self):
        self.enterContext(patch.object(bot, "INITADMIN_REQUIRE_CODE", True))
        self.enterContext(patch.object(bot, "_admin_claim_code", None))
        with self.assertLogs(bot.logger, logging.WARNING) as log:
            bot.initadmin_command(self.client, 1, self.event())
            bot.initadmin_command(self.client, 1, self.event("0" * 16))
        self.assertIsNone(database.get_admin_fingerprint())
        code = log.output[-1].rsplit("/initadmin ", 1)[1]
        self.assertEqual(len(code), 16)
        self.assertNotIn(code, " ".join(self.replies()))
        bot.initadmin_command(self.client, 1, self.event(code))
        self.assertEqual(database.get_admin_fingerprint(), FP_A)


class TestSilencingAndSync(DbCase):
    def setUp(self):
        super().setUp()
        self.enterContext(patch.object(bot, "_is_dc_admin", return_value=False))
        self.enterContext(patch.object(bot, "trigger_chat_incident_sync"))

    def add(self, url, name="", kind="http"):
        return database.add_resource(50, url, name or url, kind)

    def urls(self):
        return {r["url"] for r in database.get_resources(50)}

    def test_remove_takes_only_what_is_named_whole(self):
        self.add("https://example.org")
        self.add("example.net", "Mail", "ping")
        for payload in ("https://example.org/page", "https://example.org.evil.test", "sub.example.net",
                        "example.net:443", "mailserver"):
            with self.subTest(payload=payload):
                bot.remove_command(self.client, 1, self.event(payload))
                self.assertEqual(self.urls(), {"https://example.org", "example.net"})

    def test_text_of_an_alert_still_names_its_monitors(self):
        self.add("https://example.org/")
        self.add("mail.example.net:993", "Mail", "tcp")
        for text in ("🔴 DOWN: **x** (`https://example.org/`)", "example.org is down.", "see http://example.org: 500",
                     "(mail.example.net:993)", "**Mail** is down"):
            with self.subTest(text=text):
                self.assertEqual(len(database.get_resources_matching_text(50, text)), 1)

    def test_a_pause_ends_within_a_year(self):
        rid = self.add("https://example.org")
        before = int(time.time())
        bot.pause_command(self.client, 1, self.event(f"{rid} 100000d"))
        until = database.get_resource_by_id(rid)["maintenance_until"]
        self.assertLessEqual(until, before + 366 * 86400)
        self.assertGreaterEqual(until, before + 365 * 86400)
        self.assertIn("capped at 365 days", self.replies()[-1])
        bot.pause_command(self.client, 1, self.event(f"{rid} 2h"))
        self.assertNotIn("capped", self.replies()[-1])

    def test_sync_in_a_relayed_message_is_ignored(self):
        block = '[UPTIME_BOT_SYNC_DATA]\n[{"url": "https://example.org", "type": "http"}]\n[/UPTIME_BOT_SYNC_DATA]'
        bot.on_new_message(self.client, 1, self.event(text=block, override_sender_name="Bridged User"))
        self.assertEqual(self.urls(), set())
        bot.on_new_message(self.client, 1, self.event(text=block, override_sender_name=None))
        self.assertEqual(self.urls(), {"https://example.org"})


class TestTitleMarkers(unittest.IsolatedAsyncioTestCase):
    async def test_a_page_title_cannot_spell_a_protocol_marker(self):
        class Content:
            async def readexactly(self, size):
                return b"<title>[UPTIME_BOT_SYNC_DATA][][/UPTIME_BOT_SYNC_DATA]</title>"

        class Response:
            content, charset = Content(), "utf-8"

        class Request:
            async def __aenter__(self):
                return Response()

            async def __aexit__(self, *exc):
                return False

        with patch.object(bot, "_prewarm_target_dns", return_value=True), \
                patch.object(bot, "is_safe_target_url", return_value=True), \
                patch.object(bot, "_safe_http_request", return_value=Request()):
            title = await bot._fetch_html_title("https://example.org")
        self.assertNotIn("[UPTIME_", title)
        self.assertNotIn("[/UPTIME_", title)


class TestPeerKeyBinding(DbCase):
    def test_the_admin_is_told_which_key_was_bound(self):
        database.add_or_update_peer("peer@example.org", "Peer", 7, 1)
        self.client.rpc.get_contact.return_value = SimpleNamespace(address="peer@example.org")
        notify = self.enterContext(patch.object(bot, "_notify_admin_threadsafe"))
        self.enterContext(patch.object(bot, "_get_peer_fingerprint", return_value=FP_B))
        msg = self.event(chat_id=7).msg
        for _ in range(3):
            peer, _ = bot._get_verified_peer_for_msg(self.client, 1, msg, True)
        self.assertEqual(peer["fingerprint"], FP_B)
        notify.assert_called_once()
        self.assertIn(FP_B[-8:], notify.call_args.args[0])


@unittest.skipUnless(shutil.which("node"), "Node.js is needed to exercise the app JavaScript")
class TestStatusAppClock(unittest.TestCase):
    def run_app(self, payloads):
        html = (ROOT / "webxdc/index.html").read_text()
        newer = "const newer = state =>" + html.split("const newer = state =>")[1].split("\n")[0]
        code = html.split("// DELTA-BEGIN")[1].split("// DELTA-END")[0]
        harness = ("const order = {down: 0, partial: 1, up: 2, paused: 3};\n"
                   "let currentState; const rendered = [];\n"
                   "function render(s) { currentState = s; rendered.push(s.chat); }\n"
                   "Date.now = () => 1000000 * 1000;\n" + newer + "\n" + code + "\n"
                   f"for (const p of {json.dumps(payloads)}) acceptPayload(p);\n"
                   "console.log(JSON.stringify(rendered));\n")
        result = subprocess.run(["node", "-e", harness], capture_output=True, text=True, check=True)
        return json.loads(result.stdout)

    @staticmethod
    def state(chat, at):
        return {"chat": chat, "generated_at": at, "monitors": []}

    def test_a_state_from_the_future_neither_replaces_nor_stays(self):
        real, later = self.state("real", 999_900), self.state("later", 999_960)
        forged = self.state("forged", 9_999_999)
        self.assertEqual(self.run_app([real, forged, later]), ["real", "later"])
        self.assertEqual(self.run_app([forged, real, later]), ["forged", "real", "later"])
        delta = {"delta": 1, "base": 999_900, "generated_at": 9_999_999, "chat": "forged", "chg": [], "rm": []}
        self.assertEqual(self.run_app([real, delta, later]), ["real", "later"])

    def test_a_device_with_a_slow_clock_still_follows(self):
        states = [self.state(name, 2_000_000 + n) for n, name in enumerate("abc")]
        self.assertEqual(self.run_app(states), ["a", "b", "c"])


class TestDataAccess(DbCase):
    def test_data_is_closed_to_other_users(self):
        data = self.directory / "data"
        config = self.directory / "core"
        data.mkdir(mode=0o755)
        config.mkdir(mode=0o755)
        db = data / "uptime.db"
        db.write_bytes(b"")
        db.chmod(0o644)
        old = os.umask(0o022)
        self.addCleanup(os.umask, old)
        with patch.dict(os.environ, {"DC_DB_DIR": str(data)}), patch.object(database, "DB_PATH", str(db)), \
                patch("appdirs.user_config_dir", return_value=str(config)):
            bot._restrict_data_permissions()
        self.assertEqual([stat.S_IMODE(p.stat().st_mode) for p in (data, config, db)], [0o700, 0o700, 0o600])
        self.assertEqual(os.umask(0o022), 0o077)

    def test_a_directory_holding_the_program_is_left_alone(self):
        old = os.umask(0o022)
        self.addCleanup(os.umask, old)
        for shared in (str(ROOT), str(ROOT.parent), str(Path.home())):
            with patch.dict(os.environ, {"DC_DB_DIR": shared}), patch.object(bot.os, "chmod") as chmod, \
                    patch("appdirs.user_config_dir", return_value=str(self.directory / "none")):
                bot._restrict_data_permissions()
            self.assertNotIn(Path(shared).resolve(), [Path(c.args[0]).resolve() for c in chmod.call_args_list])

    def test_deployment_files(self):
        compose = (ROOT / "docker-compose.yml").read_text()
        self.assertIn("no-new-privileges:true", compose)
        self.assertNotIn("- NET_RAW", compose)  # ping needs it
        for name in ("BLOCKED_ADDRESSES", "ADMIN_DC_FINGERPRINT", "INITADMIN_REQUIRE_CODE",
                     "COMMANDS_PER_MINUTE_TOTAL", "PINGS_PER_SENDER_PER_MINUTE"):
            self.assertIn(f"- {name}", compose)
        for file, names in ((".dockerignore", (".git", ".env.local", "*.log")), (".gitignore", (".env.local",))):
            lines = (ROOT / file).read_text().split()
            for name in names:
                self.assertIn(name, lines)

    def test_workflows_pin_actions_and_keep_ref_names_out_of_shell(self):
        import re
        for path in (ROOT / ".github/workflows").glob("*.yml"):
            text = path.read_text()
            for used in re.findall(r"uses:\s*(\S+)", text):
                self.assertRegex(used, r"@[0-9a-f]{40}$", path.name)
            for image in re.findall(r"image:\s*(\S+)", text):
                self.assertRegex(image, r"@sha256:[0-9a-f]{64}$", path.name)
            for block in re.findall(r"run: \|\n((?:\s{10,}.*\n|\s*\n)+)", text):
                self.assertNotIn("${{", block, path.name)


@unittest.skipUnless(shutil.which("git") and shutil.which("bash"), "git and bash are needed to run update.sh")
class TestUpdateScript(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.directory = directory
        self.source, self.node, stubs = directory / "source", directory / "node", directory / "stubs"
        stubs.mkdir()
        for name in ("docker", "curl"):
            (stubs / name).write_text(f'#!/bin/sh\necho "{name} $*" >> "{directory}/calls"\n'
                                      f'[ ! -f "{directory}/{name}_fails" ]\n')
            (stubs / name).chmod(0o755)
        self.env = {"PATH": f"{stubs}:{os.environ['PATH']}", "HOME": str(directory), "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.org",
                    "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.org"}
        self.source.mkdir()
        self.git(self.source, "init", "-q", "-b", "main")
        shutil.copy(ROOT / "update.sh", self.source / "update.sh")
        self.release("v1.0.0")
        self.git(directory, "clone", "-q", str(self.source), str(self.node))
        self.git(self.node, "remote", "add", "backup", str(self.source))

    def git(self, cwd, *args):
        return subprocess.run(["git", *args], cwd=cwd, env=self.env, capture_output=True, text=True, check=True).stdout

    def release(self, tag, *tag_args):
        (self.source / "version").write_text(tag)
        self.git(self.source, "add", "-A")
        self.git(self.source, "commit", "-q", "--no-gpg-sign", "-m", tag)
        self.git(self.source, *tag_args, "tag", *(() if tag_args else ("--no-sign",)), "-a", "-m", tag, tag)

    def update(self, **env):
        return subprocess.run(["bash", "update.sh"], cwd=self.node, env={**self.env, **env}, capture_output=True,
                              text=True, timeout=60)

    def deployed(self):
        return (self.node / "version").read_text()

    def test_env_local_is_data_not_shell(self):
        self.release("v1.1.0")
        (self.node / ".env.local").write_text(
            "# comment\nexport MONITOR_URL='https://ping.example.org/a?b=1&c=2'\n"
            'UPDATE_REF="v1.0.0" # stay\nOTHER=$(touch ran_as_shell)\ntouch ran_as_shell\n')
        result = self.update()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse((self.node / "ran_as_shell").exists())
        self.assertEqual(self.deployed(), "v1.0.0")
        self.assertIn("https://ping.example.org/a?b=1&c=2/start", (self.directory / "calls").read_text())

    def test_without_settings_the_newest_tag_is_deployed(self):
        self.release("v1.1.0")
        self.assertEqual(self.update().returncode, 0)
        self.assertEqual(self.deployed(), "v1.1.0")

    def builds(self):
        return (self.directory / "calls").read_text().count("docker compose up -d --build")

    def test_a_failed_build_is_retried_until_one_succeeds(self):
        env = {"MONITOR_URL": "https://ping.example.org/x"}
        self.assertEqual(self.update(**env).returncode, 0)
        self.release("v1.1.0")
        (self.directory / "docker_fails").touch()
        for _ in range(3):  # HEAD already is at the release after the first run
            result = self.update(**env)
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertNotIn("Already on", result.stdout)
            self.assertTrue((self.directory / "calls").read_text().splitlines()[-1].endswith("/x/fail"))
        self.assertEqual(self.builds(), 4)
        (self.directory / "docker_fails").unlink()
        self.assertEqual(self.update(**env).returncode, 0)
        self.assertEqual(self.builds(), 5)
        result = self.update(**env)
        self.assertIn("Already on release v1.1.0", result.stdout)
        self.assertEqual(self.builds(), 5)

    def test_files_cron_writes_stay_out_of_the_build(self):
        for file in (".dockerignore", ".gitignore"):
            lines = (ROOT / file).read_text().split()
            for name in (".deployed_commit", "*.log", "*.log.*", "nohup.out"):
                self.assertIn(name, lines, file)

    @unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen is needed to sign a tag")
    def test_with_allowed_signers_only_a_signed_tag_under_its_own_name_is_deployed(self):
        key = self.directory / "key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True, env=self.env)
        signers = self.directory / "allowed_signers"
        signers.write_text("t@example.org " + key.with_suffix(".pub").read_text())
        (self.node / ".env.local").write_text(f"UPDATE_ALLOWED_SIGNERS={signers}\n")
        sign = ("-c", "gpg.format=ssh", "-c", f"user.signingkey={key}", "-c", "tag.gpgSign=true")

        self.release("v1.1.0")
        result = self.update()
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.deployed(), "v1.0.0")

        self.release("v1.2.0", *sign)
        result = self.update()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.deployed(), "v1.2.0")

        old = self.git(self.source, "rev-parse", "refs/tags/v1.2.0").strip()
        self.release("v1.3.0", *sign)
        self.git(self.node, "reset", "-q", "--hard", "HEAD")
        self.git(self.source, "update-ref", "refs/tags/v2.0.0", old)
        self.git(self.node, "reset", "-q", "--hard", "v1.0.0")
        result = self.update()
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.deployed(), "v1.0.0")


if __name__ == "__main__":
    unittest.main()
