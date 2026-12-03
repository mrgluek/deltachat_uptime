"""3.1.1: a status app chat whose hashed state changes about once a minute (a node vote flipping, a monitor
moving between up and partial, the votes arriving in another order) sent 27-30 mails an hour and hit the hourly
cap. The votes are hashed in a stable order, and a chat with 30 or more monitors waits five minutes between
non-urgent updates, like a chat with 10 or more members. Scale tests assert queries and core calls per pass."""
import asyncio
import json
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bot
import database
from test_release_310 import Base, NOW

NODES = ["DE", "IT", "PL", "RU1", "RU2", "RU3", "US"]


def votes(order=None, flip=None):
    names = list(order or NODES)
    return json.dumps([{"node": n, "status": "down" if n == flip else "up", "latency_ms": 20, "error": None}
                       for n in names])


class StableNodeOrder(Base):
    def monitor(self, order):
        return {"id": 1, "name": "M", "url": "https://m.example.org/", "type": "http", "status": "up", "since": None,
                "uptime30": 100.0, "nodes": [{"node": n, "status": "up", "latency_ms": 5, "error": None} for n in order]}

    def state(self, order):
        return {"v": 5, "chat": "C", "generated_at": NOW, "counts": {"up": 1, "partial": 0, "down": 0},
                "monitors": [self.monitor(order)], "events": [], "event_serial": 0, "incidents": [], "partial_outages": []}

    def test_a_change_of_vote_order_alone_is_not_a_new_state(self):
        a, b = self.state(NODES), self.state(list(reversed(NODES)))
        self.assertEqual(bot.status_state_hash(a), bot.status_state_hash(b))
        self.assertEqual(bot._monitor_sig(a["monitors"][0]), bot._monitor_sig(b["monitors"][0]))

    def test_a_change_of_a_vote_status_still_is(self):
        a, b = self.state(NODES), self.state(list(reversed(NODES)))
        b["monitors"][0]["nodes"][0]["status"] = "down"
        self.assertNotEqual(bot.status_state_hash(a), bot.status_state_hash(b))

    def test_a_missing_node_still_is(self):
        self.assertNotEqual(bot.status_state_hash(self.state(NODES)), bot.status_state_hash(self.state(NODES[:-1])))

    def test_the_state_sent_to_the_app_keeps_the_order_it_was_built_in(self):
        self.assertEqual([n["node"] for n in self.state(list(reversed(NODES)))["monitors"][0]["nodes"]], list(reversed(NODES)))
        database.get_or_create_chat_token(5)
        database.add_resource(5, "https://m.example.org/", "M", "http")
        rid = database.get_resources(5)[0]["id"]
        with database._writer_transaction() as conn:
            conn.execute("UPDATE resources SET last_votes = ? WHERE id = ?", (votes(list(reversed(NODES))), rid))
        built = [n["node"] for n in bot.build_status_state(5)["monitors"][0]["nodes"]]
        self.assertEqual(built, list(reversed(NODES)))

    def test_the_audit_signature_ignores_order(self):
        row = {"id": 1, "name": "M", "url": "u", "type": "http", "status": "up", "alert_state": "up", "last_changed": 1,
               "degraded_since": None, "maintenance_until": None}
        one = bot._status_rows_signature([{**row, "last_votes": votes()}], NOW)
        two = bot._status_rows_signature([{**row, "last_votes": votes(list(reversed(NODES)))}], NOW)
        three = bot._status_rows_signature([{**row, "last_votes": votes(flip="DE")}], NOW)
        self.assertEqual(one, two)
        self.assertNotEqual(one, three)


class IntervalByMonitorCount(Base):
    def test_interval_and_cap_by_members_monitors_and_realtime(self):
        self.assertEqual(bot.LARGE_STATUS_CHAT_MIN_MONITORS, 30)
        for members, monitors, interval, cap in ((3, 29, 60, 30), (3, 30, 300, 30), (3, 90, 300, 30),
                                                 (10, 1, 300, 12), (10, 90, 300, 12), (0, 0, 60, 30)):
            with self.subTest(members=members, monitors=monitors):
                self.assertEqual(bot.status_mail_interval_for(False, members, monitors), interval)
                self.assertEqual(bot.status_mail_cap_for(False, members), cap)
        self.assertEqual(bot.status_mail_interval_for(True, 3, 90), bot.REALTIME_EMAIL_INTERVAL)
        self.assertEqual(bot.status_mail_interval_for(True, 30, 90), bot.REALTIME_EMAIL_INTERVAL)


class BigChatInTheAudit(Base):
    """Chats 1000 (30 monitors) and 1001 (29), 3 members each; the app was last sent 120 s ago."""
    SIZES = {1000: 30, 1001: 29}

    def run_pass(self, at=NOW):
        with patch.multiple(bot, dc_accid=1, dc_bot_instance=self.client, STATUS_REALTIME_CHATS=set()), \
             patch.object(bot, "queue_status_app") as queue, patch("bot.time.time", return_value=at):
            asyncio.run(bot.push_status_apps())
        return queue

    def build(self):
        self.rpc = MagicMock()
        self.rpc.get_existing_msg_ids.side_effect = lambda acc, ids: list(ids)
        self.rpc.get_basic_chat_info.side_effect = lambda acc, chat: {"name": f"Chat {chat}"}
        self.rpc.get_chat_contacts.return_value = [1, 2, 3]
        self.client = MagicMock(rpc=self.rpc)
        for chat, size in self.SIZES.items():
            database.get_or_create_chat_token(chat)
            database.set_chat_report_app(chat, "on")
            for m in range(size):
                database.add_resource(chat, f"https://m{m}.chat{chat}.example.org/", f"M{m}", "http")
            state = bot.build_status_state(chat, chat_name=f"Chat {chat}")
            database.set_chat_webxdc(chat, chat * 10, bot.status_state_hash(state), NOW - 120)
            database.set_chat_status_line(chat, chat * 10 + 1, bot._status_line_hash(bot.status_line_text(state)))
            for key, value in (("app_version", str(bot.WEBXDC_APP_VERSION)), ("posted_at", str(NOW - 3600)),
                               ("update_count", "5"), ("full_state_hash", bot.status_full_state_hash(state)),
                               ("chat_name", f"Chat {chat}"), ("dirty", "1"), ("clean", "1")):
                database.set_config(f"webxdc_{key}:{chat}", value)

    def flip_down(self, chat):
        with database._writer_transaction() as conn:  # a probe result: no journal entry, no dirty revision
            conn.execute("UPDATE resources SET status = 'down' WHERE dc_chat_id = ? AND name = 'M0'", (chat,))

    def queued(self, at):
        return sorted(c.args[0] for c in self.run_pass(at).call_args_list)

    def test_a_chat_with_30_monitors_and_few_members_is_held_to_300_seconds(self):
        self.build()
        self.run_pass(NOW - 100)  # fills the name and member cache
        self.flip_down(1000)
        self.flip_down(1001)
        self.assertEqual(self.queued(NOW), [1001])            # 120 s after the last send: 29 monitors keep 60 s
        self.assertEqual(self.queued(NOW + 150), [1001])
        self.assertEqual(self.queued(NOW + 179), [1001])      # 299 s after the last send: still held
        self.assertEqual(self.queued(NOW + 180), [1000, 1001])  # 300 s

    def test_delivery_holds_a_chat_with_30_monitors_to_300_seconds_too(self):
        """_deliver_status_app rechecks the interval when the queued job runs, with the monitor count of the state
        it has just built: dropping that count there would let a queued 30-monitor chat send after 60 s."""
        self.build()
        self.flip_down(1000)
        self.flip_down(1001)
        with patch("bot.time.time", return_value=NOW):
            bot._deliver_status_app(1000, self.client, 1)
            self.rpc.send_webxdc_status_update.assert_not_called()
            bot._deliver_status_app(1001, self.client, 1)
        self.assertEqual([c.args[1] for c in self.rpc.send_webxdc_status_update.call_args_list], [10010])
        self.rpc.send_webxdc_status_update.reset_mock()
        with patch("bot.time.time", return_value=NOW + 180):
            bot._deliver_status_app(1000, self.client, 1)
        self.assertEqual([c.args[1] for c in self.rpc.send_webxdc_status_update.call_args_list], [10000])

    def test_an_urgent_change_goes_at_once(self):
        self.build()
        self.run_pass(NOW - 100)
        self.flip_down(1000)
        database.set_config("webxdc_dirty:1000", "2")         # a monitor edit or an incident bumps both revisions (3.1.2)
        database.set_config("webxdc_urgent:1000", "2")
        self.assertEqual(self.queued(NOW), [1000])

    def test_the_audit_costs_no_more_than_before(self):
        self.build()
        self.run_pass(NOW - 100)
        connections = self.count_connections()
        self.rpc.reset_mock()
        self.run_pass(NOW)
        self.assertLessEqual(connections.call_count, 8)
        self.assertEqual(self.rpc.get_existing_msg_ids.call_count, 1)
        self.assertEqual(self.rpc.get_chat_contacts.call_count, 0)


class SimulatedProductionChat(Base):
    """90 monitors with 7 voting nodes, 3 members, the state changing about once a minute: a vote flipping, a
    monitor moving between up and partial, and the votes arriving in another order (no change of state)."""
    CHAT = 10

    def setUp(self):
        super().setUp()
        self.rpc = MagicMock()
        self.rpc.get_existing_msg_ids.side_effect = lambda acc, ids: list(ids)
        self.rpc.get_basic_chat_info.return_value = {"name": "Chat"}
        self.rpc.get_chat_contacts.return_value = [1, 2, 3]
        self.client = MagicMock(rpc=self.rpc)
        chat = self.CHAT
        database.get_or_create_chat_token(chat)
        database.set_chat_report_app(chat, "on")
        for m in range(90):
            database.add_resource(chat, f"https://m{m}.example.org/", f"M{m}", "http")
        with database._writer_transaction() as conn:
            conn.execute("UPDATE resources SET last_votes = ? WHERE dc_chat_id = ?", (votes(), chat))
        self.ids = [r["id"] for r in database.get_resources(chat)]
        state = bot.build_status_state(chat, chat_name="Chat")
        database.set_chat_webxdc(chat, 100, bot.status_state_hash(state), NOW - 3600)
        database.set_chat_status_line(chat, 101, bot._status_line_hash(bot.status_line_text(state)))
        for key, value in (("app_version", str(bot.WEBXDC_APP_VERSION)), ("posted_at", str(NOW - 7200)),
                           ("update_count", "5"), ("full_state_hash", bot.status_full_state_hash(state)),
                           ("chat_name", "Chat"), ("dirty", "1"), ("clean", "1")):
            database.set_config(f"webxdc_{key}:{chat}", value)

    def change(self, minute, at):
        rid = self.ids[minute % 90]
        kind = minute % 3
        with database._writer_transaction() as conn:
            if kind == 0:    # a node's vote flips
                conn.execute("UPDATE resources SET last_votes = ? WHERE id = ?", (votes(flip=NODES[minute % 7]), rid))
            elif kind == 1:  # the same votes in another order: no change of state
                order = NODES[minute % 7:] + NODES[:minute % 7]
                conn.execute("UPDATE resources SET last_votes = ? WHERE id = ?", (votes(order), rid))
            else:            # a monitor moves between up and partial
                conn.execute("UPDATE resources SET alert_state = CASE alert_state WHEN 'degraded' THEN 'up' ELSE 'degraded' END,"
                             " degraded_since = ? WHERE id = ?", (at, rid))

    def deliver(self, chat, at):
        """What _deliver_status_app records for a sent update."""
        state = bot.build_status_state(chat, chat_name="Chat")
        database.set_chat_webxdc(chat, 100, bot.status_state_hash(state), at)
        database.set_chat_status_line(chat, 101, bot._status_line_hash(bot.status_line_text(state)))
        updates = [t for t in json.loads(database.get_config(f"webxdc_updates:{chat}") or "[]") if at - t < 3600]
        database.set_config(f"webxdc_updates:{chat}", json.dumps(updates + [at]))
        database.set_config(f"webxdc_full_state_hash:{chat}", bot.status_full_state_hash(state))

    def test_sends_per_hour_and_cost_per_pass(self):
        sends, passes, rpc_calls = [], 0, 0
        real = database._connect
        counter = Mock(side_effect=real)
        with patch.object(database, "_connect", counter), \
             patch.multiple(bot, dc_accid=1, dc_bot_instance=self.client, STATUS_REALTIME_CHATS=set()):
            for step in range(120 + 2):                       # 30 s passes over one hour, after one warm-up pass
                at = NOW + (step - 2) * 30
                if step >= 2 and (step - 2) % 2 == 0:
                    self.change((step - 2) // 2, at)
                calls_before = len(self.rpc.method_calls)
                with patch.object(bot, "queue_status_app") as queue, patch("bot.time.time", return_value=at):
                    asyncio.run(bot.push_status_apps())
                if step >= 2:
                    passes += 1
                    rpc_calls += len(self.rpc.method_calls) - calls_before
                if queue.called:
                    with patch("bot.time.time", return_value=at):
                        self.deliver(self.CHAT, at)
                    if step >= 2:
                        sends.append(at)
        connections = counter.call_count
        print(f"\nsimulated chat (90 monitors, 7 nodes, a change a minute): {len(sends)} sends in one hour, "
              f"{connections / (passes + 2):.2f} connections and {rpc_calls / passes:.2f} core calls per 30 s pass")
        self.assertLessEqual(len(sends), 12)
        self.assertGreaterEqual(len(sends), 8)


class UpgradeFromTheOldHash(SimulatedProductionChat):
    test_sends_per_hour_and_cost_per_pass = None  # the parent's simulation runs once, in its own class

    def test_the_first_pass_after_the_upgrade_sends_one_update_and_no_burst(self):
        """The hash stored by 3.1.0 was taken over the votes in arrival order. A chat whose votes are not in
        name order has a different hash under 3.1.1: one update once its interval has passed, then the new
        hash is stored and nothing more is sent while the state is unchanged."""
        with database._writer_transaction() as conn:
            for i, rid in enumerate(self.ids[:20]):
                conn.execute("UPDATE resources SET last_votes = ? WHERE id = ?", (votes(NODES[i % 7:] + NODES[:i % 7]), rid))
        with patch.object(bot, "_status_node_flags",
                          lambda m: [[n.get("node"), n.get("status")] for n in m.get("nodes", [])]):
            old = bot.status_state_hash(bot.build_status_state(self.CHAT, chat_name="Chat"))
        database.set_chat_webxdc(self.CHAT, 100, old, NOW - 3600)
        self.assertNotEqual(old, bot.status_state_hash(bot.build_status_state(self.CHAT, chat_name="Chat")))
        sent = []
        with patch.multiple(bot, dc_accid=1, dc_bot_instance=self.client, STATUS_REALTIME_CHATS=set()):
            for step in range(40):  # 20 minutes of 30 s passes with no change at all
                at = NOW + step * 30
                with patch.object(bot, "queue_status_app") as queue, patch("bot.time.time", return_value=at):
                    asyncio.run(bot.push_status_apps())
                if queue.called:
                    sent.append(step)
                    with patch("bot.time.time", return_value=at):
                        self.deliver(self.CHAT, at)
        self.assertEqual(sent, [0])


class Release(Base):
    def test_version_has_a_changelog_section(self):
        self.assertGreaterEqual(tuple(map(int, bot.VERSION.split("."))), (3, 1, 1))
        self.assertIn("## [3.1.1]", (Path(__file__).resolve().parents[1] / "CHANGELOG.md").read_text())


if __name__ == "__main__":
    unittest.main()
