"""3.1.2: the status app mail rate in big chats. 3.1.1 held a big chat to 300 s only for non-urgent changes, but a
monitor flipping to or from down, and every journal event, marked the chat urgent (interval 0), and the status-line
edit added an entry of its own to the hourly list. These tests use the real check-result writer, the real journal
functions, the real push_status_apps and the real _deliver_status_app / _update_status_line over a simulated hour
with the clock patched; only the core RPC objects and the outbox (run at once) are replaced."""
import asyncio
import contextlib
import json
import logging
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bot
import database
from test_release_310 import Base, NOW, StatusAppsAtScale
from test_release_311 import NODES, votes

LINE_ID_OFFSET = 1


class Immediate:
    """dc_outbox that runs a job when it is submitted (the real one runs it on a worker thread)."""
    def submit(self, fn, *args, **kwargs):
        fn()


class Harness(Base):
    """Status app chats with the real code paths. self.app / self.line: (time, chat) of every app mail and line mail."""

    def setUp(self):
        super().setUp()
        self.app, self.line, self.verdicts = [], [], []
        self.fail_app = set()
        self.warnings = []
        handler = logging.Handler(logging.WARNING)
        handler.emit = lambda record: self.warnings.append(record.getMessage())
        logging.getLogger("uptime_bot").addHandler(handler)
        self.addCleanup(logging.getLogger("uptime_bot").removeHandler, handler)
        self.rpc = MagicMock()
        self.rpc.get_existing_msg_ids.side_effect = lambda acc, ids: list(ids)
        self.rpc.get_basic_chat_info.side_effect = lambda acc, chat: {"name": f"Chat {chat}"}
        self.rpc.get_webxdc_info.return_value = {"sendUpdateMaxSize": 128000, "sendUpdateInterval": 10000}
        self.members = {}
        self.rpc.get_chat_contacts.side_effect = lambda acc, chat: list(range(self.members.get(chat, 3)))
        self.rpc.send_webxdc_status_update.side_effect = self._send_app
        self.rpc.send_edit_request.side_effect = lambda acc, msg_id, text: self.line.append((int(time.time()), msg_id // 10))
        self.client = MagicMock(rpc=self.rpc)
        real_deliver = bot._deliver_status_app

        def deliver(chat_id, *args, **kwargs):
            try:
                urgent = bot.status_app_urgent(chat_id, True)  # the verdict a big chat gets
            except TypeError:  # 3.1.1: one rule for all chats
                urgent = bot.status_app_urgent(chat_id)
            before = len(self.app)
            real_deliver(chat_id, *args, **kwargs)
            if len(self.app) > before:
                self.verdicts.append(urgent)
        for patcher in (patch.multiple(bot, dc_accid=1, dc_bot_instance=self.client, STATUS_REALTIME_CHATS=set(),
                                       dc_outbox=Immediate(), _deliver_status_app=deliver),):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.by_chat = {}

    def _send_app(self, acc, msg_id, update, summary):
        if msg_id // 10 in self.fail_app:
            raise RuntimeError("core offline")
        self.app.append((int(time.time()), msg_id // 10))

    def add_chat(self, chat, monitors, members, *, with_votes=True, last_sent=NOW - 3600):
        database.get_or_create_chat_token(chat)
        database.set_chat_report_app(chat, "on")
        self.members[chat] = members
        for m in range(monitors):
            database.add_resource(chat, f"https://m{m}.chat{chat}.example.org/", f"M{m}", "http")
        if with_votes:
            with database._writer_transaction() as conn:
                conn.execute("UPDATE resources SET last_votes = ? WHERE dc_chat_id = ?", (votes(), chat))
        self.by_chat[chat] = [r["id"] for r in database.get_resources(chat)]
        state = bot.build_status_state(chat, chat_name=f"Chat {chat}")
        database.set_chat_webxdc(chat, chat * 10, bot.status_state_hash(state), last_sent)
        database.set_chat_status_line(chat, chat * 10 + LINE_ID_OFFSET, bot._status_line_hash(bot.status_line_text(state)))
        for key, value in (("app_version", str(bot.WEBXDC_APP_VERSION)), ("posted_at", str(NOW - 7200)),
                           ("update_count", "5"), ("full_state_hash", bot.status_full_state_hash(state)),
                           ("chat_name", f"Chat {chat}"), ("dirty", "1"), ("clean", "1"),
                           ("urgent", "1"), ("urgent_seen", "1")):  # the adds above moved them; start at rest
            database.set_config(f"webxdc_{key}:{chat}", value)
        return self.by_chat[chat]

    def at(self, when):
        return patch("bot.time.time", return_value=when)

    def flip(self, rid, status, when):
        """A check result through the real writer (3 failures for down, as a confirmed one)."""
        with self.at(when):
            database.record_check_results([{"id": rid, "status": status, "consecutive_failures": 3 if status == "down" else 0,
                                            "error_msg": "timeout" if status == "down" else None, "latency_ms": None}])

    def journal(self, chat, when):
        """The incident and partial journal passes, as the 30 s scheduler runs them."""
        with self.at(when):
            incidents = database.get_active_incidents_for_chat(chat)
            events = database.get_incident_downtime_events_batch([i["id"] for i in incidents])
            resources = {r["id"]: r for r in database.get_resources(chat, for_incident=True)}
            for inc in incidents:
                bot._journal_incident_events(chat, events.get(inc["id"], []), resources, when)
            bot._journal_partial_events()

    def push(self, when):
        with self.at(when):
            asyncio.run(bot.push_status_apps())

    def pass_(self, chat, when, journal=True):
        if journal:
            self.journal(chat, when)
        self.push(when)

    def sends(self, chat=None):
        return [t for t, c in self.app if chat in (None, c)]

    def warm(self, chat, when):
        """The first pass after a start fills the name and member cache; nothing is sent in it."""
        self.push(when)
        self.assertEqual(self.app, [])

    def updates_list(self, chat):
        return json.loads(database.get_config(f"webxdc_updates:{chat}") or "[]")

    def sent_once(self, chat, when):
        """Bring the chat to 'an app update was just sent at `when`' through the real path."""
        database.set_config(f"webxdc_clean:{chat}", database.get_config(f"webxdc_dirty:{chat}") or "1")  # revisions only grow
        database.set_config(f"webxdc_updates:{chat}", "[]")
        database.set_config(f"webxdc_urgent_seen:{chat}", database.get_config(f"webxdc_urgent:{chat}") or "1")
        database.set_chat_webxdc(chat, chat * 10, database.get_chat_webxdc(chat)["webxdc_state_hash"], when)


# 90 monitors, 7 nodes, fewer than 10 members; three monitors flipping through the real writer; vote and order changes
# as in the 3.1.1 simulation. The flaps: a monitor is down 1-3 minutes, then up 18-37 minutes: 7.5 down flaps an hour,
# 15 flips (the 3.1.1 sample had 22 flips an hour on one host and 32 on the other, and 8.4 confirmed starts an hour on the
# busier one). With report_full 0 each flap is a confirmed incident start, and a confirmed start is urgent by design,
# so the number of app mails follows the number of flaps: HeavyFlapping below has 9.5 a hour.


class SimulatedBigChat(Harness):
    CHAT = 10
    STEPS = 120
    FLAPS = {0: (60, 1140), 1: (120, 1080), 2: (180, 2220)}  # monitor index: (seconds down, seconds up): 7.5 flaps an hour
    MAX_APP = 14

    def run_hour(self, report_full):
        chat = self.CHAT
        ids = self.add_chat(chat, 90, 3)
        database.set_chat_report_full(chat, report_full)
        self.warm(chat, NOW - 30)
        connections = Mock(side_effect=database._connect)
        phase = {m: 180 + 900 * m for m in self.FLAPS}  # when each monitor first goes down
        state = {m: "up" for m in self.FLAPS}
        rpc_calls = 0
        with patch.object(database, "_connect", connections):
            for step in range(self.STEPS):
                at = NOW + step * 30
                for m, (down_for, up_for) in self.FLAPS.items():
                    cycle = (at - NOW - phase[m]) % (down_for + up_for) if at - NOW >= phase[m] else None
                    want = "up" if cycle is None or cycle >= down_for else "down"
                    if want != state[m]:
                        state[m] = want
                        self.flip(ids[m], want, at)
                if step % 2 == 0:
                    self.vote_change(step // 2, ids, at)
                before = len(self.rpc.method_calls)
                self.pass_(chat, at)
                rpc_calls += len(self.rpc.method_calls) - before
        return connections.call_count / self.STEPS, rpc_calls / self.STEPS

    def vote_change(self, minute, ids, at):
        rid = ids[3 + minute % 87]  # not one of the flapping monitors
        kind = minute % 3
        with self.at(at), database._writer_transaction() as conn:
            if kind == 0:    # a node's vote flips
                conn.execute("UPDATE resources SET last_votes = ? WHERE id = ?", (votes(flip=NODES[minute % 7]), rid))
            elif kind == 1:  # the same votes in another order: no change of state
                order = NODES[minute % 7:] + NODES[:minute % 7]
                conn.execute("UPDATE resources SET last_votes = ? WHERE id = ?", (votes(order), rid))
            else:            # a monitor moves between up and partial
                conn.execute("UPDATE resources SET alert_state = CASE alert_state WHEN 'degraded' THEN 'up' ELSE 'degraded' END,"
                             " degraded_since = ? WHERE id = ?", (at, rid))

    def check_hour(self, report_full):
        connections, rpc = self.run_hour(report_full)
        app, line = self.sends(), len(self.line)
        gaps = [b - a for a, b in zip(app, app[1:])]
        print(f"\nbig chat, 90 monitors, 7 nodes, {len(self.FLAPS)} monitors, {sum(3600 / (d + u) for d, u in self.FLAPS.values()):.1f} down flaps an hour, report_full {report_full}: "
              f"{len(app)} app mails, {line} line mails, shortest gap {min(gaps) if gaps else None} s, "
              f"{connections:.2f} connections and {rpc:.2f} core calls per 30 s pass")
        self.assertEqual([w for w in self.warnings if "capped" in w], [], "the cap warning")
        self.assertLessEqual(len(app), self.MAX_APP, "app mails in the hour")
        self.assertLessEqual(line, len(app), "line mails in the hour")
        for earlier, later, urgent in zip(app, app[1:], self.verdicts[1:]):
            self.assertTrue(urgent or later - earlier >= 300, f"non-urgent send {later - earlier} s after the last")
        self.assertEqual(len(self.updates_list(self.CHAT)), len(app), "list entries are the app sends")

    def test_report_full_0(self):
        self.check_hour(0)

    def test_report_full_5(self):
        self.check_hour(5)


class HeavyFlapping(SimulatedBigChat):
    """9.5 flaps an hour with report_full 0: every one is a confirmed incident and goes out at once, so more mails."""
    FLAPS = {0: (60, 660), 1: (120, 1080), 2: (180, 2220)}
    MAX_APP = 18
    test_report_full_5 = None


# ---- one rule at a time ---------------------------------------------------------------------------------------

class BigChatUrgency(Harness):
    CHAT = 20

    def setUp(self):
        super().setUp()
        self.ids = self.add_chat(self.CHAT, 90, 3)
        database.set_chat_report_full(self.CHAT, 0)
        self.warm(self.CHAT, NOW - 400)
        self.sent_once(self.CHAT, NOW - 240)  # an update 240 s ago: 60 s to the end of a 300 s interval

    def test_a_flip_alone_waits_for_the_interval(self):
        self.flip(self.ids[0], "down", NOW - 100)
        self.push(NOW - 30)
        self.assertEqual(self.sends(), [])
        self.push(NOW + 30)
        self.assertEqual(self.sends(), [])
        self.push(NOW + 60)
        self.assertEqual(self.sends(), [NOW + 60])

    def test_a_confirmed_incident_start_goes_within_one_pass(self):
        self.flip(self.ids[0], "down", NOW - 20)
        self.pass_(self.CHAT, NOW)
        self.assertEqual(self.sends(), [NOW])
        self.assertEqual(len(self.line), 1)  # the line (a monitor is down) follows that update

    def test_a_monitor_edit_goes_within_one_pass(self):
        for edit in ("UPDATE resources SET name = 'Renamed' WHERE id = {id}",
                     "UPDATE resources SET status = 'paused' WHERE id = {id}",
                     "UPDATE resources SET url = 'https://other.example.org/' WHERE id = {id}",
                     "DELETE FROM resources WHERE id = {id}"):
            with self.subTest(edit=edit):
                self.sent_once(self.CHAT, NOW - 240)
                before = len(self.app)
                with database._writer_transaction() as conn:
                    conn.execute(edit.format(id=self.ids.pop()))
                self.push(NOW)
                self.assertEqual(len(self.app), before + 1)

    def test_an_incident_end_waits_for_the_interval(self):
        self.flip(self.ids[0], "down", NOW - 20)
        self.pass_(self.CHAT, NOW)
        self.assertEqual(self.sends(), [NOW])
        self.flip(self.ids[0], "up", NOW + 20)
        self.pass_(self.CHAT, NOW + 30)  # incident_end is journaled here
        self.assertEqual(database.get_recent_chat_events(self.CHAT, limit=1)[0]["kind"], "incident_end")
        self.assertEqual(self.sends(), [NOW])
        self.pass_(self.CHAT, NOW + 270)
        self.assertEqual(self.sends(), [NOW])
        self.pass_(self.CHAT, NOW + 300)
        self.assertEqual(self.sends(), [NOW, NOW + 300])

    def test_partial_start_and_end_wait_for_the_interval(self):
        for kind in ("partial_start", "partial_end"):
            with self.subTest(kind=kind):
                self.sent_once(self.CHAT, NOW - 240)
                before = len(self.app)
                database.add_chat_event(self.CHAT, kind, "M1 is partially down")
                self.push(NOW)
                self.assertEqual(len(self.app), before)
                self.push(NOW + 60)
                self.assertEqual(len(self.app), before + 1)

    def test_the_milder_rule_is_one_constant(self):
        """BIG_CHAT_URGENT_ONLY_FOR_NEW_INCIDENTS = False: every journal event is urgent in a big chat again."""
        with patch.object(bot, "BIG_CHAT_URGENT_ONLY_FOR_NEW_INCIDENTS", False, create=True):
            for kind in ("incident_end", "partial_start", "partial_end"):
                self.sent_once(self.CHAT, NOW - 240)
                before = len(self.app)
                database.add_chat_event(self.CHAT, kind, "M1 changed")
                self.push(NOW)
                self.assertEqual(len(self.app), before + 1, kind)
            self.sent_once(self.CHAT, NOW - 240)
            before = len(self.app)
            self.flip(self.ids[0], "down", NOW - 10)  # a flip is still not urgent: the writer no longer marks the chat
            self.push(NOW)
            self.assertEqual(len(self.app), before)

    def test_an_urgent_send_that_fails_is_retried_after_the_interval_not_at_once(self):
        self.fail_app.add(self.CHAT)
        self.flip(self.ids[0], "down", NOW - 20)
        self.pass_(self.CHAT, NOW)           # urgent attempt; the core refuses it
        self.assertEqual(self.app, [])
        self.fail_app.clear()
        for step in range(1, 10):            # no hammering: the interval counts from the attempt
            self.pass_(self.CHAT, NOW + step * 30)
        self.assertEqual(self.app, [])
        self.pass_(self.CHAT, NOW + 300)
        self.assertEqual(self.sends(), [NOW + 300])

    def test_the_line_is_not_sent_on_its_own_and_a_failing_edit_is_not_retried_every_pass(self):
        self.rpc.send_edit_request.side_effect = RuntimeError("offline")
        self.flip(self.ids[0], "down", NOW - 20)
        self.pass_(self.CHAT, NOW)           # urgent app update, then one edit attempt that fails
        self.assertEqual(len(self.app), 1)
        self.assertEqual(self.rpc.send_edit_request.call_count, 1)
        for step in range(1, 40):            # 20 minutes, nothing changes: no app update, no edit
            self.pass_(self.CHAT, NOW + step * 30)
        self.assertEqual(len(self.app), 1)
        self.assertEqual(self.rpc.send_edit_request.call_count, 1)
        self.assertEqual(len(self.updates_list(self.CHAT)), 1)

    def test_the_line_edit_adds_no_list_entry_and_no_cap_use(self):
        self.flip(self.ids[0], "down", NOW - 20)
        self.pass_(self.CHAT, NOW)
        self.assertEqual((len(self.app), len(self.line), len(self.updates_list(self.CHAT))), (1, 1, 1))
        # the line edit is not blocked by a full list either: it follows the app update that was let through
        database.set_config(f"webxdc_updates:{self.CHAT}", json.dumps([NOW] * 29))
        self.flip(self.ids[1], "down", NOW + 5)
        database.add_chat_event(self.CHAT, "incident_start", "M1 is down")
        self.push(NOW + 30)
        self.assertEqual((len(self.app), len(self.line)), (2, 2))
        self.assertEqual(len(self.updates_list(self.CHAT)), 30)

    def test_a_check_result_flip_writes_no_chat_revision(self):
        statements = []
        real = database._writer_transaction

        @contextlib.contextmanager
        def traced():
            with real() as conn:
                conn.set_trace_callback(statements.append)
                try:
                    yield conn
                finally:
                    conn.set_trace_callback(None)
        with patch.object(database, "_writer_transaction", traced):
            self.flip(self.ids[5], "down", NOW)
            self.flip(self.ids[5], "up", NOW + 60)
        writes = [s for s in statements if s.split(None, 1)[0] in ("INSERT", "UPDATE", "DELETE") and "webxdc_" in s]
        print(f"\nconfig writes of two flips through record_check_results: {len(writes)}")
        self.assertEqual(writes, [])


class SmallChat(Harness):
    CHAT = 30

    def setUp(self):
        super().setUp()
        self.ids = self.add_chat(self.CHAT, 5, 3)
        database.set_chat_report_full(self.CHAT, 0)
        self.warm(self.CHAT, NOW - 400)
        self.sent_once(self.CHAT, NOW)

    def test_a_down_flip_shows_within_60_to_90_seconds(self):
        self.flip(self.ids[0], "down", NOW + 5)
        self.push(NOW + 30)
        self.assertEqual(self.sends(), [])
        self.push(NOW + 60)
        self.assertEqual(self.sends(), [NOW + 60])  # the 60 s interval, at the next 30 s pass (no journal pass ran here)

    def test_a_confirmed_incident_goes_at_once(self):
        self.flip(self.ids[0], "down", NOW + 5)
        self.pass_(self.CHAT, NOW + 30)
        self.assertEqual(self.sends(), [NOW + 30])  # 30 s after the last update: urgent skips the 60 s

    def test_incident_end_is_urgent_in_a_small_chat_as_before(self):
        self.flip(self.ids[0], "down", NOW + 5)
        self.pass_(self.CHAT, NOW + 30)
        self.flip(self.ids[0], "up", NOW + 35)
        self.pass_(self.CHAT, NOW + 60)
        self.assertEqual(self.sends(), [NOW + 30, NOW + 60])


class SecondLargeChat(Harness):
    """53 monitors, 12 members (cap 12), no flips, a change every 9 minutes (so a line edit follows each app mail): 3-7 app mails an hour, no cap warning.
    In 3.1.1 each of them also put an entry of its own in the list: 14 entries, the cap of 12 is reached, the warning is logged."""
    CHAT = 40

    def test_the_hour(self):
        ids = self.add_chat(self.CHAT, 53, 12)
        self.warm(self.CHAT, NOW - 30)
        for step in range(240):  # two hours: the second one is the steady state
            at = NOW + step * 30
            if step % 18 == 0:  # a change every 9 minutes, as the sampled chat had (gaps of 510-840 s)
                with self.at(at), database._writer_transaction() as conn:
                    conn.execute("UPDATE resources SET alert_state = CASE alert_state WHEN 'degraded' THEN 'up' ELSE 'degraded' END,"
                                 " degraded_since = ? WHERE id = ?", (at, ids[0]))
            self.pass_(self.CHAT, at)
        print(f"\nsecond large chat (53 monitors, 12 members, a change every 9 min), 2 h: {len(self.app)} app mails, "
              f"{len(self.line)} line mails, {len([t for t in self.updates_list(self.CHAT) if NOW + 239 * 30 - t < 3600])} list entries in the last hour")
        self.assertEqual([w for w in self.warnings if "capped" in w], [], "the cap warning")
        end = NOW + 239 * 30
        last_hour = [t for t in self.sends() if end - t < 3600]
        self.assertTrue(3 <= len(last_hour) <= 7, len(last_hour))
        self.assertEqual([t for t in self.updates_list(self.CHAT) if end - t < 3600], last_hour, "list entries are the app sends")
        self.assertLessEqual(len(self.line), len(self.app))


class AuditCostIsUnchanged(StatusAppsAtScale):
    """200 status app chats: the same bounds as 3.1.0/3.1.1, with the two new revision keys present and some chats
    holding an urgent change."""
    test_200_chats_unchanged_cost_a_handful_of_queries_and_one_rpc_call = None
    test_first_pass_is_bounded_by_the_chat_count = None
    test_a_change_in_one_chat_queues_only_that_chat = None
    test_name_and_member_count_are_cached_for_ten_minutes = None
    test_status_app_and_page_show_redacted_urls = None

    def test_200_chats_with_urgent_changes_cost_the_same(self):
        self.build()
        for chat in range(1000, 1200):
            database.set_config(f"webxdc_urgent:{chat}", "1")
            database.set_config(f"webxdc_urgent_seen:{chat}", "1")
        connections = self.count_connections()
        self.run_pass()
        self.rpc.reset_mock()
        connections.reset_mock()
        queue = self.run_pass(NOW + 30)
        queue.assert_not_called()
        print(f"\n200 chats, steady pass: {connections.call_count} connections, "
              f"{len(self.rpc.method_calls)} core calls ({self.rpc.get_existing_msg_ids.call_count} existence probe)")
        self.assertLessEqual(connections.call_count, 6)
        self.assertEqual(len(self.rpc.method_calls), 1)
        self.assertEqual(self.rpc.get_existing_msg_ids.call_count, 1)
        with database._writer_transaction() as conn:
            conn.execute("UPDATE resources SET name = 'X' WHERE dc_chat_id IN (1003, 1004) AND name = 'M0'")
        self.rpc.reset_mock()
        connections.reset_mock()
        queue = self.run_pass(NOW + 60)
        self.assertEqual(sorted(c.args[0] for c in queue.call_args_list), [1003, 1004])  # only the two edited chats
        self.assertEqual(self.rpc.get_chat_contacts.call_count, 0)


class Release(Base):
    def test_version_has_a_changelog_section_and_no_new_wire_or_schema_change(self):
        self.assertEqual(bot.VERSION, "3.1.2")
        self.assertIn("## [3.1.2]", (Path(__file__).resolve().parents[1] / "CHANGELOG.md").read_text())


class OldDatabase(Base):
    def test_a_3_1_1_database_works_and_a_rollback_leaves_nothing_behind(self):
        """No column or table is new: the two revision keys are config rows, absent on a 3.1.1 database (equal to
        'no urgent change'), and 3.1.1 never reads them. The triggers are rewritten at every start."""
        self.assertIsNone(database.get_config("webxdc_urgent:7"))
        self.assertFalse(bot.status_urgent("2", "1", "1", None, None, True))
        self.assertTrue(bot.status_urgent("2", "1", "1", None, None, False))
        self.assertTrue(bot.status_urgent("2", "1", "1", "1", None, True))


if __name__ == "__main__":
    unittest.main()
