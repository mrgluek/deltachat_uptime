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
                urgent = bot.status_app_urgent(chat_id, bot.status_chat_is_large(self.members.get(chat_id, 3), len(self.by_chat[chat_id])))
            except (TypeError, AttributeError):  # 3.1.1 / f70d984: another signature
                urgent = bot.status_app_urgent(chat_id, True) if "long_interval" in bot.status_app_urgent.__code__.co_varnames \
                    else bot.status_app_urgent(chat_id)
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

    def line_list(self, chat):
        return json.loads(database.get_config(f"webxdc_line_edits:{chat}") or "[]")

    def capped_warnings(self):
        return [w for w in self.warnings if "capped" in w]

    def partial(self, rid, on, when):
        """A partial outage through the real writers: the alert state and votes, then the outage row."""
        with self.at(when):
            if on:
                database.update_resource_alert_state(rid, "degraded", votes(flip="DE"), when)
                database.start_partial_outage(rid, when, '["DE"]')
            else:
                database.update_resource_alert_state(rid, "up", votes(), 0)
                database.end_partial_outage(rid, when)

    def go_live(self, chat):
        """An open app with live updates: the realtime interval (1800 s) applies to the chat."""
        database.set_chat_report_live(chat, "on")
        patcher = patch.object(bot, "_status_realtime_msg_active", return_value=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def sent_once(self, chat, when):
        """Bring the chat to 'an app update was just sent at `when`' through the real path."""
        database.set_config(f"webxdc_clean:{chat}", database.get_config(f"webxdc_dirty:{chat}") or "1")  # revisions only grow
        database.set_config(f"webxdc_updates:{chat}", "[]")
        database.set_config(f"webxdc_line_edits:{chat}", "[]")
        database.set_config(f"webxdc_urgent_seen:{chat}", database.get_config(f"webxdc_urgent:{chat}") or "1")
        database.set_chat_webxdc(chat, chat * 10, database.get_chat_webxdc(chat)["webxdc_state_hash"], when)


# ---- the production hour ----------------------------------------------------------------------------------------
# 90 monitors, 7 nodes; a vote change a minute (as in the 3.1.1 simulation); through the real writers: flips at about
# 28 an hour (one monitor 90 s down / 110 s up for its first 20 minutes, two slower ones: the 3.1.1 sample had 22 flips
# an hour on one host and 32 on the other), a monitor in partial outage for 2 minutes every 5 (de2 had 11.7 partial
# starts an hour), report_full and report_partial 0, 2 and 5.
FLAPPERS = {0: dict(down=90, up=110, first=60, until=1260),    # 6 down flaps
            1: dict(down=120, up=600, first=300, until=3600),  # 5
            2: dict(down=180, up=900, first=900, until=3600)}  # 3
PARTIAL_MONITOR = 3


class ProductionHour(Harness):
    CHAT = 10
    STEPS = 120
    MEMBERS = 3
    REPORT = 0
    MAX_TOTAL = 16

    def vote_change(self, minute, ids, at):
        rid = ids[4 + minute % 86]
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

    def run_hour(self, report, members, monitors=90):
        chat = self.CHAT
        ids = self.add_chat(chat, monitors, members)
        database.set_chat_report_full(chat, report)
        database.set_chat_report_partial(chat, report)
        self.warm(chat, NOW - 30)
        state = {m: "up" for m in FLAPPERS}
        partial_on = False
        connections, rpc_calls, flips = Mock(side_effect=database._connect), 0, 0
        with patch.object(database, "_connect", connections):
            for step in range(self.STEPS):
                at = NOW + step * 30
                for m, f in FLAPPERS.items():
                    t = at - NOW - f["first"]
                    want = "down" if (0 <= t and at - NOW < f["until"] and t % (f["down"] + f["up"]) < f["down"]) else "up"
                    if want != state[m]:
                        state[m] = want
                        flips += 1
                        self.flip(ids[m], want, at)
                want_partial = (at - NOW) % 300 < 120 and at - NOW >= 120
                if want_partial != partial_on:
                    partial_on = want_partial
                    self.partial(ids[PARTIAL_MONITOR], partial_on, at)
                if step % 2 == 0:
                    self.vote_change(step // 2, ids, at)
                before = len(self.rpc.method_calls)
                self.pass_(chat, at)
                rpc_calls += len(self.rpc.method_calls) - before
        self.flips = flips
        self.cost = (connections.call_count / self.STEPS, rpc_calls / self.STEPS)

    def report_hour(self, label):
        app, line = self.sends(), len(self.line)
        gaps = [b - a for a, b in zip(app, app[1:])]
        print(f"\n{label}: flips {self.flips}, {len(app)} app + {line} line = {len(app) + line} mails, "
              f"shortest app gap {min(gaps) if gaps else None} s, cap warnings {len(self.capped_warnings())}, "
              f"{self.cost[0]:.2f} connections and {self.cost[1]:.2f} core calls per 30 s pass")

    def check_hour(self, report, members, max_total=16, warnings=False):
        self.run_hour(report, members)
        self.report_hour(f"big chat, {members} members, report {report}")
        app, line = self.sends(), len(self.line)
        self.assertTrue(22 <= self.flips <= 36, self.flips)
        self.assertLessEqual(len(app) + line, max_total, "mails (app + line) in the hour")
        # the list entries are the sends, and together they never exceed the cap that applied (30 for an urgent send)
        self.assertEqual(len(self.updates_list(self.CHAT)), len(app))
        self.assertEqual(len(self.line_list(self.CHAT)), line)
        self.assertLessEqual(len(app) + line, 30)
        for earlier, later, urgent in zip(app, app[1:], self.verdicts[1:]):
            self.assertGreaterEqual(later - earlier, bot.URGENT_FLOOR if urgent else 300)
        if not warnings:
            self.assertEqual(self.capped_warnings(), [], "the cap warning")

    # The bound is 16 mails (app + line) an hour. Where it cannot be met the bound is the measured number, and why:
    # a vote change a minute already wants 12 app mails an hour at 300 s; every confirmed incident start (urgent, 120 s
    # floor) comes on top, and with report_full 0 each of the 14 flaps an hour is one; report_full 2 confirms the two
    # slower monitors only (about 8 an hour). An urgent send has the cap of 30, and so has the line edit that goes
    # with it; every other line edit takes the plain cap (12 with 10+ members). A 12-member chat passes 12 only that way.
    def test_3_members_report_5(self): self.check_hour(5, 3)
    def test_3_members_report_2(self): self.check_hour(2, 3, max_total=20)
    def test_3_members_report_0(self): self.check_hour(0, 3, max_total=30, warnings=True)
    def test_12_members_report_5(self): self.check_hour(5, 12, max_total=12, warnings=True)  # at the cap of 12: the warning is right
    def test_12_members_report_2(self): self.check_hour(2, 12, max_total=15, warnings=True)
    def test_12_members_report_0(self): self.check_hour(0, 12, max_total=26, warnings=True)

    def test_the_milder_rule_over_an_hour(self):
        """BIG_CHAT_URGENT_ONLY_FOR_NEW_INCIDENTS = False: incident ends and partial events are urgent in a big chat too.
        Not bounded to 16: the number is reported (the PR table)."""
        with patch.object(bot, "BIG_CHAT_URGENT_ONLY_FOR_NEW_INCIDENTS", False, create=True):
            self.run_hour(0, 3)
        self.report_hour("MILDER RULE, big chat, 3 members, report 0")
        self.assertLessEqual(len(self.sends()) + len(self.line), 30)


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
        self.assertEqual(len(self.line), 1)  # an urgent send takes its line edit along at once

    def test_the_urgent_floor_holds_an_incident_start_until_120_seconds_after_the_last_send(self):
        self.sent_once(self.CHAT, NOW - 60)
        self.flip(self.ids[0], "down", NOW - 20)
        self.pass_(self.CHAT, NOW)
        self.pass_(self.CHAT, NOW + 30)
        self.assertEqual(self.sends(), [])
        self.pass_(self.CHAT, NOW + 60)
        self.assertEqual(self.sends(), [NOW + 60])  # 120 s after the last send, not 300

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
        """BIG_CHAT_URGENT_ONLY_FOR_NEW_INCIDENTS = False: every journal event is urgent in a big chat again (the floor stays)."""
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

    # -- the pinned line in a big chat --

    def test_the_line_of_a_non_urgent_update_waits_for_its_own_gap_of_15_minutes(self):
        self.sent_once(self.CHAT, NOW - 400)
        database.set_config(f"webxdc_line_edits:{self.CHAT}", json.dumps([NOW - 100]))  # an edit 100 s ago
        self.flip(self.ids[0], "down", NOW - 20)  # a flip: non-urgent
        self.push(NOW)
        self.assertEqual((len(self.app), len(self.line)), (1, 0))      # the app went, the line has to wait
        for step in range(1, 27):
            self.push(NOW + step * 30)
        self.assertEqual(len(self.line), 0)                           # still inside the 900 s after the edit at NOW - 100
        self.push(NOW + 810)                                           # 910 s after that edit: one line-only edit
        self.assertEqual(self.line, [(NOW + 810, self.CHAT)])
        self.assertEqual(len(self.app), 1)
        self.push(NOW + 840)
        self.assertEqual(len(self.line), 1)

    def test_a_failed_line_edit_is_retried_on_its_own_after_the_gap_not_every_pass(self):
        self.rpc.send_edit_request.side_effect = RuntimeError("offline")
        self.flip(self.ids[0], "down", NOW - 20)
        self.pass_(self.CHAT, NOW)           # urgent app update with its line edit, which fails
        self.assertEqual((len(self.app), self.rpc.send_edit_request.call_count), (1, 1))
        for step in range(1, 30):            # 14.5 minutes of nothing: no app update, no edit
            self.pass_(self.CHAT, NOW + step * 30)
        self.assertEqual((len(self.app), self.rpc.send_edit_request.call_count), (1, 1))
        self.rpc.send_edit_request.side_effect = lambda acc, msg_id, text: self.line.append((int(time.time()), msg_id // 10))
        self.pass_(self.CHAT, NOW + 900)     # the gap has passed: one line-only edit, which now works
        self.assertEqual((len(self.app), len(self.line)), (1, 1))
        self.pass_(self.CHAT, NOW + 930)
        self.assertEqual(len(self.line), 1)
        self.assertEqual(self.app and len(self.line_list(self.CHAT)), 2)

    def test_app_updates_and_line_edits_together_stay_within_the_cap_and_the_warning_is_logged(self):
        database.set_config(f"webxdc_updates:{self.CHAT}", json.dumps([NOW - 200] * 29))
        self.flip(self.ids[0], "down", NOW - 20)
        self.pass_(self.CHAT, NOW)           # app update 30 of 30 (an urgent send has the cap of 30): its line edit is the 31st
        self.assertEqual((len(self.app), len(self.line)), (1, 0))
        self.assertEqual(len(self.updates_list(self.CHAT)) + len(self.line_list(self.CHAT)), 30)
        self.assertEqual(len(self.capped_warnings()), 1)
        self.pass_(self.CHAT, NOW + 60)
        self.assertEqual(len(self.capped_warnings()), 1)  # once an hour

    def test_the_line_edit_has_a_list_of_its_own_and_adds_no_entry_to_the_app_list(self):
        self.flip(self.ids[0], "down", NOW - 20)
        self.pass_(self.CHAT, NOW)
        self.assertEqual((len(self.app), len(self.line), len(self.updates_list(self.CHAT)), len(self.line_list(self.CHAT))),
                         (1, 1, 1, 1))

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
    """5 monitors, 3 members: the timings of 3.1.1 for a confirmed incident, with and without a live session."""
    CHAT = 30
    LIVE = False

    def setUp(self):
        super().setUp()
        self.ids = self.add_chat(self.CHAT, 5, 3)
        database.set_chat_report_full(self.CHAT, 0)
        database.set_chat_report_partial(self.CHAT, 0)
        if self.LIVE:
            self.go_live(self.CHAT)
        self.warm(self.CHAT, NOW - 400)
        self.sent_once(self.CHAT, NOW)

    def test_a_confirmed_incident_goes_at_once(self):
        self.flip(self.ids[0], "down", NOW + 5)
        self.pass_(self.CHAT, NOW + 30)
        self.assertEqual(self.sends(), [NOW + 30])  # 30 s after the last update: urgent skips the interval, no floor

    def test_incident_end_goes_at_once(self):
        self.flip(self.ids[0], "down", NOW + 5)
        self.pass_(self.CHAT, NOW + 30)
        self.flip(self.ids[0], "up", NOW + 35)
        self.pass_(self.CHAT, NOW + 60)
        self.assertEqual(self.sends(), [NOW + 30, NOW + 60])

    def test_partial_start_and_end_go_at_once(self):
        self.partial(self.ids[1], True, NOW + 5)
        self.pass_(self.CHAT, NOW + 30)
        self.partial(self.ids[1], False, NOW + 35)
        self.pass_(self.CHAT, NOW + 60)
        self.assertEqual(self.sends(), [NOW + 30, NOW + 60])
        kinds = [e["kind"] for e in database.get_recent_chat_events(self.CHAT, limit=5)]
        self.assertEqual(kinds[:2], ["partial_end", "partial_start"])

    def test_the_line_follows_every_app_update(self):
        self.flip(self.ids[0], "down", NOW + 5)
        self.pass_(self.CHAT, NOW + 30)
        self.flip(self.ids[0], "up", NOW + 35)
        self.pass_(self.CHAT, NOW + 60)
        self.assertEqual(len(self.line), 2)

    def test_a_failed_line_edit_is_retried_after_the_app_interval(self):
        self.rpc.send_edit_request.side_effect = RuntimeError("offline")
        self.flip(self.ids[0], "down", NOW + 5)
        self.pass_(self.CHAT, NOW + 30)
        self.assertEqual((len(self.app), self.rpc.send_edit_request.call_count), (1, 1))
        self.rpc.send_edit_request.side_effect = lambda acc, msg_id, text: self.line.append((int(time.time()), msg_id // 10))
        gap = bot.status_mail_interval(self.CHAT, 3, 5)  # 60 s, or 1800 s with a live session
        self.pass_(self.CHAT, NOW + 30 + gap - 30)
        self.assertEqual(self.line, [])
        self.pass_(self.CHAT, NOW + 30 + gap)
        self.assertEqual(len(self.line), 1)
        self.assertEqual(len(self.app), 1)


class SmallChatLive(SmallChat):
    """The same chat with an open app: incident ends and partial events stay urgent, a flip alone waits (1800 s)."""
    LIVE = True
    test_a_failed_line_edit_is_retried_after_the_app_interval = None  # the live gap (1800 s) is also the full-state refresh

    def test_a_flip_alone_waits_for_the_live_interval(self):
        self.flip(self.ids[0], "down", NOW + 5)
        self.push(NOW + 60)
        self.push(NOW + 1790)
        self.assertEqual(self.sends(), [])
        self.push(NOW + 1800)
        self.assertEqual(self.sends(), [NOW + 1800])


class SecondLargeChat(Harness):
    """53 monitors, 12 members (cap 12), a change every 9 minutes (a line edit follows an app mail when its gap has
    passed): the mails (app + line) an hour are not above 3.1.1's 12 and no cap warning is logged."""
    CHAT = 40

    def test_the_hour(self):
        ids = self.add_chat(self.CHAT, 53, 12)
        self.warm(self.CHAT, NOW - 30)
        for step in range(240):  # two hours: the second one is the steady state
            at = NOW + step * 30
            if step % 18 == 0:
                with self.at(at), database._writer_transaction() as conn:
                    conn.execute("UPDATE resources SET alert_state = CASE alert_state WHEN 'degraded' THEN 'up' ELSE 'degraded' END,"
                                 " degraded_since = ? WHERE id = ?", (at, ids[0]))
            self.pass_(self.CHAT, at)
        end = NOW + 239 * 30
        app = [t for t in self.sends() if end - t < 3600]
        line = [t for t, c in self.line if end - t < 3600]
        print(f"\nsecond large chat (53 monitors, 12 members, a change every 9 min), last hour of 2: {len(app)} app + {len(line)} line "
              f"= {len(app) + len(line)} mails, cap warnings {len(self.capped_warnings())}")
        self.assertEqual(self.capped_warnings(), [], "the cap warning")
        self.assertTrue(3 <= len(app) <= 7, len(app))
        self.assertLessEqual(len(app) + len(line), 12)
        self.assertEqual([t for t in self.updates_list(self.CHAT) if end - t < 3600], app, "list entries are the app sends")


class AuditCostIsUnchanged(StatusAppsAtScale):
    """200 status app chats: the same bounds as 3.1.0/3.1.1, with the revision and line-edit keys present and some chats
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
            database.set_config(f"webxdc_line_edits:{chat}", json.dumps([NOW - 100]))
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
        queue = self.run_pass(NOW + 60)
        self.assertEqual(sorted(c.args[0] for c in queue.call_args_list), [1003, 1004])  # only the two edited chats
        self.assertEqual(self.rpc.get_chat_contacts.call_count, 0)

    def test_200_chats_with_a_stale_line_wait_for_their_gap_without_work_per_pass(self):
        """A chat whose line differs from the saved hash is looked at again when its line gap ends, not every pass."""
        self.build()
        for chat in range(1000, 1200):
            database.set_chat_status_line(chat, chat * 10 + 1, "stale")
            database.set_config(f"webxdc_line_edits:{chat}", json.dumps([NOW - 10]))
        self.run_pass()
        connections = self.count_connections()
        self.rpc.reset_mock()
        connections.reset_mock()
        queue = self.run_pass(NOW + 30)
        queue.assert_not_called()
        self.assertLessEqual(connections.call_count, 6)
        self.assertEqual(len(self.rpc.method_calls), 1)
        queue = self.run_pass(NOW + 700)  # the small chats' gap (60 s) is long over: every chat is due once
        self.assertEqual(len(queue.call_args_list), 200)


class Release(Base):
    def test_version_has_a_changelog_section_and_no_new_wire_or_schema_change(self):
        self.assertGreaterEqual(tuple(map(int, bot.VERSION.split("."))), (3, 1, 2))
        self.assertIn("## [3.1.2]", (Path(__file__).resolve().parents[1] / "CHANGELOG.md").read_text())


class Rules(Base):
    def test_the_big_chat_rule_is_keyed_on_members_and_monitors_not_on_the_interval(self):
        for members, monitors, big in ((3, 29, False), (9, 5, False), (10, 5, True), (3, 30, True), (0, 0, False)):
            self.assertEqual(bot.status_chat_is_large(members, monitors), big)
        self.assertTrue(bot.status_urgent("2", "1", "1", None, None, False))   # small chat, live or not: any journal event
        self.assertFalse(bot.status_urgent("2", "1", "1", None, None, True))   # big chat: only the urgent counter
        self.assertTrue(bot.status_urgent("2", "1", "1", "1", None, True))
        self.assertEqual((bot.status_send_interval(300, True, True), bot.status_send_interval(300, True, False),
                          bot.status_send_interval(300, False, True), bot.status_send_interval(1800, True, True)),
                         (bot.URGENT_FLOOR, 0, 300, bot.URGENT_FLOOR))
        self.assertEqual((bot.URGENT_FLOOR, bot.LINE_EDIT_GAP), (120, 900))

    def test_line_due(self):
        saved = {"status_line_msg_id": 5, "status_line_hash": "a"}
        self.assertEqual(bot.status_line_due(saved, "a", [], NOW, True, 300), (False, None))      # nothing stale
        self.assertEqual(bot.status_line_due(saved, "b", [], NOW, True, 300), (True, None))
        self.assertEqual(bot.status_line_due(saved, "b", [NOW - 899], NOW, True, 300), (False, NOW + 1))
        self.assertEqual(bot.status_line_due(saved, "b", [NOW - 900], NOW, True, 300), (True, None))
        self.assertEqual(bot.status_line_due(saved, "b", [NOW - 59], NOW, False, 60), (False, NOW + 1))
        self.assertEqual(bot.status_line_due({**saved, "status_line_msg_id": None}, "b", [], NOW, True, 300), (False, None))


if __name__ == "__main__":
    unittest.main()
