"""3.4.0: /graph <id>, a picture of a monitor's last 24 hours and 30 days, and the recording of the
periods without data (bot stopped, host offline, paused, removed from the chat) that it needs."""
import asyncio
import datetime
import io
import os
import random
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bot
import database
import graph
from PIL import Image
from test_journal_connections import CountConnections

CHAT, OTHER_CHAT = 5100, 5200
DAY, HOUR = 86400, 3600
NOW = int(datetime.datetime(2026, 12, 28, 15, 40, tzinfo=datetime.timezone.utc).timestamp())
START = graph.window_start(NOW)
PICTURE_LIMIT = 130_000  # below this the core does not re-encode a picture


class Clock:
    def __init__(self, now=NOW):
        self.now = now

    def time(self):
        return self.now

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def busy_rows(count, seed, shortest=1, longest=900, span=30 * DAY):
    r = random.Random(seed)
    rows = []
    for _ in range(count):
        a = NOW - r.randrange(span)
        rows.append((a, min(NOW, a + r.randrange(shortest, longest))))
    return rows


def state_at(window, ts):
    return next(state for a, b, state in window.segments if a <= ts < b)


def red_pixels(png, box):
    image = Image.open(io.BytesIO(png)).convert("RGB").crop(box)
    return sum(n for n, (r, g, b) in image.getcolors(image.width * image.height) if r > 180 and g < 90 and b < 90)


class TestIntervals(unittest.TestCase):
    def test_overlaps_take_no_data_then_down_then_partial(self):
        segs = graph.segments(0, 100, downs=[(20, 60)], partials=[(10, 70)], gaps=[(40, 50)])
        self.assertEqual(segs, [[0, 10, graph.UP], [10, 20, graph.PARTIAL], [20, 40, graph.DOWN],
                                [40, 50, graph.NO_DATA], [50, 60, graph.DOWN], [60, 70, graph.PARTIAL],
                                [70, 100, graph.UP]])

    def test_open_outage_and_window_edges(self):
        segs = graph.segments(100, 200, downs=[(50, 120), (180, None)], partials=[(150, 500)], gaps=[])
        self.assertEqual(segs, [[100, 120, graph.DOWN], [120, 150, graph.UP], [150, 180, graph.PARTIAL],
                                [180, 200, graph.DOWN]])
        self.assertEqual(graph.segments(100, 200, [(0, 100), (200, 300)], [], []), [[100, 200, graph.UP]])

    def test_states_add_up_to_the_window(self):
        report = graph.build(NOW, busy_rows(400, 1, longest=20000) + [(NOW - HOUR, None)],
                             busy_rows(400, 2, longest=20000), [(a, b, "net") for a, b in busy_rows(40, 3)])
        for window, length in ((report.day, DAY), (report.month, NOW - START)):
            totals = [0] * 4
            previous = window.start
            for a, b, state in window.segments:
                self.assertEqual(a, previous)
                self.assertGreater(b, a)
                previous = b
                totals[state] += b - a
            self.assertEqual(previous, NOW)
            self.assertEqual(sum(totals), length)
            self.assertEqual((window.down, window.partial, window.no_data), (totals[2], totals[1], totals[3]))

    def test_day_boundary(self):
        midnight = START + 10 * DAY
        report = graph.build(NOW, [(midnight - 60, midnight + 60)], [], [])
        ends = [b for _, b, _ in report.month.segments]
        before = graph._slice(report.month.segments, ends, midnight - DAY, midnight)
        after = graph._slice(report.month.segments, ends, midnight, midnight + DAY)
        self.assertEqual(before[-1], [midnight - 60, midnight, graph.DOWN])
        self.assertEqual(after[0], [midnight, midnight + 60, graph.DOWN])

    def test_percent_is_cut_not_rounded(self):
        report = graph.build(NOW, [(NOW - 10 * DAY, NOW - 10 * DAY + 1)], [], [])
        self.assertEqual(report.month.up_percent, "99.99")
        self.assertEqual(report.day.up_percent, "100.00")
        self.assertIsNone(graph.build(NOW, [], [], [(0, NOW, "net")]).day.up_percent)

    def test_partial_and_time_without_data_are_not_downtime(self):
        report = graph.build(NOW, [(NOW - HOUR, NOW)], [(NOW - 3 * HOUR, NOW - 2 * HOUR)],
                             [(NOW - 12 * HOUR, NOW - 6 * HOUR, "net")])
        self.assertEqual(report.day.up_percent, "94.44")  # 1 h down of 18 h with data

    def test_events_wholly_without_data_are_not_counted_and_split_ones_count_once(self):
        report = graph.build(NOW, [(NOW - 5 * HOUR, NOW - 3 * HOUR), (NOW - 2 * HOUR, NOW - HOUR)],
                             [(NOW - 90 * 60, NOW - 80 * 60)],  # inside the second outage
                             [(NOW - 4 * HOUR, NOW - 4 * HOUR + 60, "net"), (NOW - 2 * HOUR, NOW - HOUR, "pause")])
        self.assertEqual(report.day.outages, 1)
        self.assertEqual(report.day.partial_periods, 0)


class TestPictureAndCaption(unittest.TestCase):
    def worst_case(self):
        return graph.build(NOW, busy_rows(1500, 4, longest=700) + busy_rows(700, 5, longest=1500),
                           busy_rows(900, 6, longest=1500),
                           [(a, b, "net") for a, b in busy_rows(200, 7, longest=4000)])

    def test_worst_case_is_below_the_size_the_core_reencodes(self):
        png = graph.render(10 ** 6, self.worst_case())
        self.assertLess(len(png), PICTURE_LIMIT)
        self.assertEqual(Image.open(io.BytesIO(png)).size, (graph.WIDTH, graph.HEIGHT))

    def test_an_outage_of_one_second_is_visible(self):
        strip_box, rows_box = (36, 198, 1044, 288), (118, 500, 1044, 1228)
        empty = graph.render(1, graph.build(NOW, [], [], []))
        self.assertEqual(red_pixels(empty, strip_box) + red_pixels(empty, rows_box), 0)
        png = graph.render(1, graph.build(NOW, [(NOW - 2 * HOUR, NOW - 2 * HOUR + 1)], [], []))
        self.assertGreaterEqual(red_pixels(png, strip_box), graph.MIN_MARK * 80)
        self.assertGreaterEqual(red_pixels(png, rows_box), graph.MIN_MARK * 15)

    def test_renders_at_the_edges_of_a_day_and_without_any_data(self):
        midnight = NOW - NOW % DAY
        for now in (midnight, midnight + 1, midnight + DAY - 1):
            graph.render(1, graph.build(now, [(now - 30, None)], [], [(0, now - 10, "added")]))
        graph.render(1, graph.build(NOW, [], [], [(0, NOW, "unchecked")]))

    def test_caption(self):
        report = graph.build(NOW, [(NOW - 2 * HOUR, NOW - HOUR), (NOW - 9 * DAY, NOW - 9 * DAY + 120)],
                             [(NOW - 3 * DAY, NOW - 3 * DAY + 600)],
                             [(START, NOW - 26 * DAY, "added"),
                              (NOW - 17 * DAY, NOW - 16 * DAY, "bot_stop"), (NOW - 600, NOW - 300, "bot_stop")])
        text = graph.caption("Пример 🚀\nsite", 42, report, unrecorded_before=NOW)
        self.assertEqual(text.split("\n"), [
            "📈 Пример 🚀 site (ID: 42)",
            "24 h: 95.81% up, 1 outage, 1h down",  # 1 h of the 23h 55m with data
            "30 d: 99.82% up, 2 outages, 1h 02m down",
            "30 d partial: 1 period, 10m",
            "No data: before 2 Dec (monitor added), 11-12 Dec and 28 Dec (bot stopped)",
            "Bot stops and pauses before 28 Dec were not recorded",
            "Details: /history 42"])

    def test_caption_without_name_partials_or_outages(self):
        report = graph.build(NOW, [], [], [])
        self.assertEqual(graph.caption("", 7, report, node_only=True).split("\n"),
                         ["📈 Monitor (ID: 7)", "24 h: 100.00% up, no outages", "30 d: 100.00% up, no outages",
                          "Checked from this node only", "Details: /history 7"])

    def test_caption_lists_at_most_three_ranges_and_ranges_over_a_month(self):
        nov30 = START + DAY
        report = graph.build(NOW, [], [], [(nov30, nov30 + 2 * DAY, "net")]
                             + [(START + d * DAY, START + d * DAY + 60, "pause") for d in (5, 8, 11, 14, 17)])
        text = graph.caption("x", 1, report)
        self.assertIn("30 Nov-1 Dec (host offline)", text)
        self.assertIn("4 Dec, 7 Dec, 10 Dec and 2 more (paused)", text)


class _Db(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.directory = Path(directory)
        database.close_db()
        self.enterContext(patch.object(database, "DB_PATH", str(self.directory / "uptime.db")))
        self.addCleanup(database.close_db)
        self.clock = Clock()
        self.enterContext(patch.object(bot, "time", self.clock))
        self.enterContext(patch.object(database, "time", self.clock))
        self.enterContext(patch.multiple(database, _mail_kind_buffer={}, _peer_traffic_buffer={}))
        database.init_db()
        self.sql("UPDATE config SET value = ? WHERE key = 'history_gaps_since'", str(NOW - 40 * DAY))

    def sql(self, statement, *args):
        with database._writer_transaction() as conn:
            return conn.execute(statement, args).fetchall()

    def gaps(self):
        return self.sql("SELECT resource_id, started_at, ended_at, kind FROM history_gaps ORDER BY id")

    def monitor(self, name="Example site", url="https://site.example.org", kind="http", chat=CHAT,
                created=NOW - 60 * DAY, last_checked=NOW - 30, status="up"):
        rid = database.add_resource(chat, url, name, kind)
        self.sql("UPDATE resources SET created_at = ?, last_checked = ?, last_changed = ?, status = ? WHERE id = ?",
                 created, last_checked, created, status, rid)
        return rid

    def down(self, rid, start, end):
        self.sql("INSERT INTO downtime_events (resource_id, went_down_at, went_up_at) VALUES (?, ?, ?)", rid, start, end)

    def partial(self, rid, start, end):
        self.sql("INSERT INTO partial_outages (resource_id, started_at, ended_at) VALUES (?, ?, ?)", rid, start, end)


class TestRecording(_Db):
    def test_pause_extension_and_resume(self):
        rid = self.monitor()
        database.set_resource_maintenance(CHAT, rid, NOW + HOUR)
        self.assertEqual(self.gaps(), [(rid, NOW, NOW + HOUR, "pause")])
        self.clock.now += 600
        database.set_resource_maintenance(CHAT, rid, NOW + 3 * HOUR)  # extended: the first ends here
        self.assertEqual(self.gaps(), [(rid, NOW, NOW + 600, "pause"), (rid, NOW + 600, NOW + 3 * HOUR, "pause")])
        self.clock.now += 600
        database.set_resource_maintenance(CHAT, rid, 0)  # /resume
        self.assertEqual(self.gaps()[1], (rid, NOW + 600, NOW + 1200, "pause"))
        self.clock.now += 600
        database.set_resource_maintenance(CHAT, rid, 0)
        self.assertEqual([g[2] for g in self.gaps()], [NOW + 600, NOW + 1200])

    def test_pause_of_another_chat_records_nothing(self):
        rid = self.monitor()
        self.assertFalse(database.set_resource_maintenance(OTHER_CHAT, rid, NOW + HOUR))
        self.assertEqual(self.gaps(), [])

    def test_time_the_bot_was_not_running(self):
        self.assertIsNone(database.record_startup_gap())  # no monitors
        self.monitor(last_checked=NOW - 200)
        self.assertIsNone(database.record_startup_gap())  # an ordinary restart
        self.sql("UPDATE resources SET last_checked = ?", NOW - HOUR)
        self.assertEqual(database.record_startup_gap(), NOW - HOUR)
        self.clock.now += 600  # it stopped again before any check
        database.record_startup_gap()
        self.assertEqual(self.gaps(), [(None, NOW - HOUR, NOW + 600, "bot_stop")])

    def test_recorded_at_start_before_the_scheduler(self):
        order = []
        loop = AsyncMock(side_effect=lambda: order.append("scheduler"))
        with patch.object(database, "record_startup_gap", side_effect=lambda: order.append("gap")), \
                patch.multiple(bot, monitoring_scheduler_loop=loop, dc_outbox=MagicMock(), async_event_loop=None,
                               _flush_peer_metrics_periodically=AsyncMock(), _peer_rt_loop=AsyncMock()):
            thread = threading.Thread(target=bot.start_monitoring_thread)
            thread.start()
            thread.join(10)
            bot.async_event_loop.close()
        self.assertEqual(order, ["gap", "scheduler"])

    def test_host_network_loss(self):
        online = [False]

        async def canary(*args):
            return online[0]

        async def run_db(func, *args):
            return func(*args)

        async def outage(seconds):
            online[0] = False
            self.assertFalse(await bot.check_host_internet_connectivity(max_age=0))
            self.clock.now += seconds / 2
            self.assertFalse(await bot.check_host_internet_connectivity(max_age=0))
            self.clock.now += seconds / 2
            online[0] = True
            self.assertTrue(await bot.check_host_internet_connectivity(max_age=0))

        with patch.multiple(bot, _test_single_canary=canary, ensure_tcp_selftest=AsyncMock(), run_db=run_db,
                            tcp_is_reliable=MagicMock(return_value=True), _host_outage_active=False,
                            _host_outage_since=0.0, _canary_last_checked=0.0, _canary_last_result=True,
                            _canary_cache_lock=asyncio.Lock()):
            asyncio.run(outage(20))
            self.assertEqual(self.gaps(), [])  # too short to lose a check
            began = int(self.clock.now)
            asyncio.run(outage(600))
        self.assertEqual(self.gaps(), [(None, began, began + 600, "net")])

    def test_chat_the_bot_was_removed_from(self):
        rid = self.monitor()
        database.set_chat_abandoned(CHAT, NOW - DAY)
        self.assertEqual(self.gaps(), [(rid, NOW - DAY, database._OPEN_GAP, "chat")])
        database.set_chat_abandoned(CHAT, None)
        self.assertEqual(self.gaps(), [(rid, NOW - DAY, NOW, "chat")])

    def test_first_start_records_what_is_paused_now(self):
        paused, gone = self.monitor(), self.monitor(url="https://gone.example.org", chat=OTHER_CHAT)
        self.sql("UPDATE resources SET maintenance_until = ? WHERE id = ?", NOW + HOUR, paused)
        database.get_or_create_chat_token(OTHER_CHAT)
        self.sql("UPDATE chats SET abandoned_at = ? WHERE dc_chat_id = ?", NOW - DAY, OTHER_CHAT)
        self.sql("DELETE FROM config WHERE key = 'history_gaps_since'")
        database.init_db()
        database.init_db()  # recorded once
        self.assertEqual(self.gaps(), [(paused, NOW, NOW + HOUR, "pause"),
                                       (gone, NOW - DAY, database._OPEN_GAP, "chat")])
        self.assertEqual(database.get_config("history_gaps_since"), str(NOW))

    def test_removed_with_the_monitor_and_after_90_days(self):
        first, second = self.monitor(), self.monitor(url="https://two.example.org", chat=OTHER_CHAT)
        database.set_resource_maintenance(CHAT, first, NOW + HOUR)
        database.set_resource_maintenance(OTHER_CHAT, second, NOW + HOUR)
        database.record_gap(NOW - 92 * DAY, NOW - 91 * DAY, "bot_stop")
        database.record_gap(NOW - 90 * DAY, NOW - 89 * DAY, "net")
        self.assertEqual(database.cleanup_old_records()["history_gaps"], 1)
        database.delete_resource(CHAT, first)
        self.assertEqual([g[0] for g in self.gaps()], [second, None])
        database.delete_chat_data(OTHER_CHAT)
        self.assertEqual([g[0] for g in self.gaps()], [None])


class _Command(_Db):
    def setUp(self):
        super().setUp()
        self.client = MagicMock()
        self.client.rpc.send_msg.return_value = 1
        self.enterContext(patch.object(bot, "MsgData", lambda **kw: SimpleNamespace(
            text=kw.get("text"), file=kw.get("file"), viewtype=kw.get("viewtype"))))
        self.enterContext(patch.object(bot, "_is_dc_admin", return_value=True))  # no command budget here
        self.enterContext(patch.multiple(bot, _graph_sent={}, _graph_chat_sent={}))
        self.reports, self.pictures = [], []
        real = graph.render

        def render(monitor_id, report):
            self.reports.append(report)
            self.pictures.append(real(monitor_id, report))
            return self.pictures[-1]

        self.enterContext(patch.object(graph, "render", render))

    def run_graph(self, payload, chat=CHAT):
        """The texts and the MsgData the command sent."""
        self.client.rpc.send_msg.reset_mock()
        event = SimpleNamespace(msg=SimpleNamespace(chat_id=chat, from_id=10), payload=str(payload))
        future = bot.graph_command(self.client, 1, event)
        if future is not None:
            future.result(30)
        return [c.args[2] for c in self.client.rpc.send_msg.call_args_list]

    def reply(self, payload, chat=CHAT):
        sent = self.run_graph(payload, chat)
        self.assertEqual(len(sent), 1)
        return sent[0]

    def report(self, rid):
        self.clock.now += bot.GRAPH_CHAT_WINDOW  # outside every limit
        self.sql("UPDATE resources SET last_checked = ? WHERE id = ? AND last_checked >= ?",
                 int(self.clock.now) - 30, rid, NOW - 60)
        message = self.reply(rid)
        self.assertIsNotNone(message.file, message.text)
        return self.reports[-1], message.text


class TestGapsAreNeverUp(_Command):
    def assertNoData(self, report, start, end):
        for ts in (start, (start + end) // 2, end - 1):
            self.assertEqual(state_at(report.month, ts), graph.NO_DATA, ts - NOW)

    def test_before_the_monitor_was_added(self):
        rid = self.monitor(created=NOW - 3 * DAY)
        database.record_gap(NOW - 10 * DAY, NOW - 9 * DAY, "bot_stop")  # older than the monitor
        report, text = self.report(rid)
        self.assertNoData(report, START, NOW - 3 * DAY)
        self.assertIn("No data: before 25 Dec (monitor added)\n", text)
        self.assertNotIn("bot stopped", text)

    def test_bot_stop_over_an_open_outage(self):
        rid = self.monitor(status="down")
        self.down(rid, NOW - 5 * HOUR, None)
        database.record_gap(NOW - 4 * HOUR, NOW - 3 * HOUR, "bot_stop")
        database.record_gap(NOW - 2 * DAY, NOW - 2 * DAY + HOUR, "net")
        report, text = self.report(rid)
        self.assertNoData(report, NOW - 4 * HOUR, NOW - 3 * HOUR)
        self.assertNoData(report, NOW - 2 * DAY, NOW - 2 * DAY + HOUR)
        self.assertEqual(state_at(report.day, NOW - 2 * HOUR), graph.DOWN)
        self.assertIn("(bot stopped)", text)
        self.assertIn("26 Dec (host offline)", text)

    def test_pause_while_up_and_while_down(self):
        up, down = self.monitor(), self.monitor(url="https://two.example.org", status="down")
        self.down(down, NOW - HOUR, None)
        for rid in (up, down):
            database.set_resource_maintenance(CHAT, rid, NOW + 2 * HOUR)
        self.clock.now += HOUR
        for rid in (up, down):
            report, text = self.report(rid)
            self.assertNoData(report, NOW, NOW + HOUR)
            self.assertIn("(paused)", text)
        self.assertEqual(state_at(self.reports[-1].day, NOW - 1), graph.DOWN)

    def test_resume_ends_the_pause(self):
        rid = self.monitor()
        database.set_resource_maintenance(CHAT, rid, NOW + 5 * HOUR)
        self.clock.now += HOUR
        database.set_resource_maintenance(CHAT, rid, 0)
        self.clock.now += HOUR
        self.sql("UPDATE resources SET last_checked = ?", NOW + 2 * HOUR)
        report, _ = self.report(rid)
        self.assertNoData(report, NOW, NOW + HOUR)
        self.assertEqual(state_at(report.day, NOW + HOUR), graph.UP)

    def test_chat_the_bot_was_removed_from(self):
        rid = self.monitor()
        database.set_chat_abandoned(CHAT, NOW - 3 * DAY)
        self.clock.now = NOW - DAY
        database.set_chat_abandoned(CHAT, None)
        self.clock.now = NOW
        report, text = self.report(rid)
        self.assertNoData(report, NOW - 3 * DAY, NOW - DAY)
        self.assertIn("(bot not in chat)", text)

    def test_checks_stopped(self):
        rid = self.monitor(last_checked=NOW - 5 * HOUR)
        report, text = self.report(rid)
        self.assertNoData(report, NOW - 5 * HOUR, NOW)
        self.assertIn("28 Dec (not checked)", text)

    def test_a_long_interval_is_not_unchecked(self):
        rid = self.monitor(url="tls://example.org@192.0.2.1:443", kind="tls", last_checked=NOW - 1500)
        self.sql("UPDATE resources SET interval = 900 WHERE id = ?", rid)
        self.assertIsNotNone(self.reply(rid).file)
        self.assertEqual(self.reports[-1].day.no_data, 0)


class TestCommand(_Command):
    def test_picture_and_caption(self):
        rid = self.monitor()
        self.down(rid, NOW - 2 * HOUR, NOW - HOUR)
        message = self.reply(rid)
        self.assertEqual(message.viewtype, bot.MessageViewtype.IMAGE)
        self.assertEqual(message.text.split("\n")[:2],
                         [f"📈 Example site (ID: {rid})", "24 h: 95.83% up, 1 outage, 1h down"])
        self.assertNotIn("site.example.org", message.text)
        self.assertNotIn("were not recorded", message.text)

    def test_same_answer_for_another_chats_monitor_and_for_none(self):
        rid = self.monitor(chat=OTHER_CHAT)
        for payload in (rid, 99999):
            message = self.reply(payload)
            self.assertEqual(message.text, f"❌ Monitor ID `{payload}` not found in this chat.")
            self.assertIsNone(message.file)
        self.assertEqual(self.pictures, [])

    def test_local_only_monitor_is_drawn_in_its_own_chat_without_its_address(self):
        rid = self.monitor(url="tls://secret.example.org@192.0.2.1:443", kind="tls", name="Label")
        message = self.reply(rid)
        self.assertIsNotNone(message.file)
        self.assertIn("Checked from this node only", message.text)
        self.assertNotIn("secret", message.text)
        self.assertNotIn("192.0.2.1", message.text)
        self.assertIsNotNone(self.reply(rid + 1000).text)
        self.assertIsNone(self.reply(rid, chat=OTHER_CHAT).file)

    def test_the_picture_does_not_depend_on_the_name_or_target(self):
        rid = self.monitor()
        self.reply(rid)
        self.sql("UPDATE resources SET name = ?, url = ? WHERE id = ?", "Другое 🚀", "https://two.example.org", rid)
        bot._graph_sent.clear()
        message = self.reply(rid)
        self.assertEqual(self.pictures[0], self.pictures[1])
        self.assertTrue(message.text.startswith("📈 Другое 🚀 (ID:"))

    def test_no_results_yet(self):
        rid = self.monitor(last_checked=None)
        message = self.reply(rid)
        self.assertEqual(message.text, f"⏳ No results yet for monitor ID `{rid}`.")
        self.assertIsNone(message.file)

    def test_node_only_line_and_partial_line(self):
        rid = self.monitor()
        self.assertIn("Checked from this node only", self.report(rid)[1])
        database.add_or_update_peer("peer@example.org", "Peer", 7, int(self.clock.now))
        self.assertNotIn("Checked from this node only", self.report(rid)[1])
        database.set_chat_alert_mode(CHAT, "local")
        self.assertIn("Checked from this node only", self.report(rid)[1])
        self.partial(rid, NOW - DAY, NOW - DAY + 600)
        text = self.report(rid)[1]
        self.assertIn("30 d partial: 1 period, 10m", text)
        self.assertNotIn("Checked from this node only", text)

    def test_note_while_the_window_reaches_before_the_recording(self):
        rid = self.monitor()
        self.sql("UPDATE config SET value = ? WHERE key = 'history_gaps_since'", str(NOW - 2 * DAY))
        self.assertIn("Bot stops and pauses before 26 Dec were not recorded", self.report(rid)[1])
        newer = self.monitor(url="https://new.example.org", created=NOW - DAY)
        self.assertNotIn("were not recorded", self.report(newer)[1])

    def test_list_and_bad_ids(self):
        self.assertIn("No resources monitored", self.reply("").text)
        ids = [self.monitor(url=f"https://{i}.example.org", name=f"Site {i}") for i in range(50)]
        with CountConnections() as connections:
            text = self.reply("").text
        self.assertEqual(connections.calls, 1)
        self.assertIn(f"`ID: {ids[-1]}` **Site 49**", text)
        for bad in ("x", "1 2", "-1", "9" * 30, "²"):
            self.assertIn("Invalid monitor ID", self.reply(bad).text, bad)

    def test_limits(self):
        ids = [self.monitor(url=f"https://{i}.example.org") for i in range(12)]
        other = self.monitor(url="https://other.example.org", chat=OTHER_CHAT)
        self.assertIsNotNone(self.reply(ids[0]).file)
        self.clock.now += bot.GRAPH_REPEAT_SECONDS - 1
        self.assertIn("less than a minute ago", self.reply(ids[0]).text)
        self.clock.now += 1
        self.assertIsNotNone(self.reply(ids[0]).file)
        self.sql("UPDATE resources SET last_checked = ?", int(self.clock.now))
        for rid in ids[1:9]:
            self.assertIsNotNone(self.reply(rid).file)
        refused = self.reply(ids[9])  # the eleventh picture
        self.assertIsNone(refused.file)
        self.assertIn("10 graphs in the last 10 minutes", refused.text)
        self.assertIsNotNone(self.reply(other, chat=OTHER_CHAT).file)
        self.assertEqual(len(self.pictures), 11)
        self.clock.now += bot.GRAPH_CHAT_WINDOW
        self.sql("UPDATE resources SET last_checked = ?", int(self.clock.now))
        self.assertIsNotNone(self.reply(ids[9]).file)
        self.assertEqual((len(bot._graph_sent), len(bot._graph_chat_sent)), (1, 1))  # old entries are dropped

    def test_the_file_is_removed_after_the_send(self):
        seen = []

        def send(accid, chat, message):
            seen.append((message.file, os.path.exists(message.file)))
            return 1

        self.client.rpc.send_msg.side_effect = send
        self.reply(self.monitor())
        path, existed = seen[0]
        self.assertTrue(existed)
        self.assertFalse(os.path.exists(path))
        self.assertEqual(Path(path).parent, self.directory / "graph_tmp")

    def test_a_file_left_by_a_failed_send_is_removed_by_a_later_command(self):
        first, second = self.monitor(), self.monitor(url="https://two.example.org")
        self.client.rpc.send_msg.side_effect = RuntimeError("core error")
        self.run_graph(first)
        left = list((self.directory / "graph_tmp").iterdir())
        self.assertEqual(len(left), 1)
        self.client.rpc.send_msg.side_effect = None
        os.utime(left[0], (self.clock.now - bot.GRAPH_FILE_MAX_AGE - 1,) * 2)
        self.reply(second)
        self.assertEqual(list((self.directory / "graph_tmp").iterdir()), [])

    def test_an_error_is_answered(self):
        rid = self.monitor()
        with patch.object(database, "get_graph_history", side_effect=RuntimeError("boom")):
            self.assertEqual(self.reply(rid).text, "❌ Could not draw the graph.")

    def test_the_caller_does_not_wait_for_the_picture(self):
        rid = self.monitor()
        release, threads = threading.Event(), []

        def draw(*args):
            threads.append(threading.current_thread().name)
            release.wait(10)
            return "done", None

        with patch.object(bot, "_draw_graph", draw):
            event = SimpleNamespace(msg=SimpleNamespace(chat_id=CHAT, from_id=10), payload=str(rid))
            future = bot.graph_command(self.client, 1, event)
            self.assertFalse(future.done())
            release.set()
            future.result(10)
        self.assertTrue(threads[0].startswith("uptime_graph"))

    def test_help_names_the_command(self):
        event = SimpleNamespace(msg=SimpleNamespace(chat_id=CHAT, from_id=10, text="/help@uptime"), payload="")
        bot.help_command(self.client, 1, event)
        self.assertIn("/graph [id]", self.client.rpc.send_msg.call_args.args[2].text)


class TestScale(_Command):
    """Production size: 200 monitors with 90 days of history, one of them with 1,500 events."""
    def fill(self):
        ids = [self.monitor(url=f"https://{i}.example.org") for i in range(200)]
        rows, parts = [], []
        for i, rid in enumerate(ids[1:]):
            rows += [(rid, a, b) for a, b in busy_rows(100, i, span=90 * DAY)]
            parts += [(rid, a, b) for a, b in busy_rows(100, -i - 1, span=90 * DAY)]
        with database._writer_transaction() as conn:
            conn.executemany("INSERT INTO downtime_events (resource_id, went_down_at, went_up_at) VALUES (?, ?, ?)",
                             rows)
            conn.executemany("INSERT INTO partial_outages (resource_id, started_at, ended_at) VALUES (?, ?, ?)", parts)
        for a, b in busy_rows(100, 99, span=90 * DAY):
            database.record_gap(a, b, "bot_stop")
        return ids

    def measure(self, rid):
        """(connections, SELECTs) of one /graph."""
        statements = []
        real = database._connect

        def traced(*args, **kwargs):
            conn = real(*args, **kwargs)
            conn.set_trace_callback(statements.append)
            return conn

        self.clock.now += bot.GRAPH_CHAT_WINDOW
        self.sql("UPDATE resources SET last_checked = ? WHERE id = ?", int(self.clock.now), rid)
        with patch.object(database, "_connect", traced), CountConnections() as connections:
            self.assertIsNotNone(self.reply(rid).file)
        conn = real()
        conn.set_trace_callback(None)
        conn.close()
        self.statements = [s for s in statements if s.lstrip().upper().startswith("SELECT")]
        return connections.calls, len(self.statements)

    def test_four_selects_on_one_connection_however_many_events(self):
        ids = self.fill()
        busy, quiet = ids[0], ids[1]
        with database._writer_transaction() as conn:
            conn.executemany("INSERT INTO downtime_events (resource_id, went_down_at, went_up_at) VALUES (?, ?, ?)",
                             [(busy, a, b) for a, b in busy_rows(700, 1000)])
            conn.executemany("INSERT INTO partial_outages (resource_id, started_at, ended_at) VALUES (?, ?, ?)",
                             [(busy, a, b) for a, b in busy_rows(800, 1001)])
            conn.execute("DELETE FROM downtime_events WHERE resource_id = ?", (quiet,))
            conn.execute("DELETE FROM partial_outages WHERE resource_id = ?", (quiet,))
            conn.executemany("INSERT INTO downtime_events (resource_id, went_down_at, went_up_at) VALUES (?, ?, ?)",
                             [(quiet, a, b) for a, b in busy_rows(10, 1002)])
        self.assertEqual(self.measure(quiet), (1, 4))
        self.assertEqual(self.measure(busy), (1, 4))
        self.assertGreater(self.reports[-1].month.outages, 500)
        self.assertLess(len(self.pictures[-1]), PICTURE_LIMIT)
        conn = database._connect()
        try:
            for statement in self.statements:
                plan = [row[3] for row in conn.execute("EXPLAIN QUERY PLAN " + statement).fetchall()]
                scans = [step for step in plan if step.startswith("SCAN") and "peers" not in step
                         and "CONSTANT" not in step]
                self.assertEqual(scans, [], statement)
        finally:
            conn.close()


class TestNotChecked(_Command):
    """Skipped checks and a sleeping host write nothing; the next stored result records that time."""
    def setUp(self):
        super().setUp()
        self.result = (True, None, 5)

        async def probe(*args, **kwargs):
            return self.result

        self.enterContext(patch.multiple(
            bot, check_network_probe=probe, check_host_internet_connectivity=AsyncMock(return_value=True),
            dc_bot_instance=None, dc_accid=None, async_event_loop=None))

    def check(self):
        asyncio.run(bot.check_group_task(database.get_resources(CHAT), asyncio.Semaphore(1)))

    def minutes(self, count):
        for _ in range(count):
            self.clock.now += 60
            self.check()

    def rows(self):
        return [g for g in self.gaps() if g[3] == "unchecked"]

    def drawn(self, rid):
        message = self.reply(rid)
        self.assertIsNotNone(message.file, message.text)
        return self.reports[-1], message.text

    def test_skipped_checks_stay_no_data_after_checks_resume(self):
        for why in (bot.RATE_LIMITED_MSG, bot.NO_IPV6_MSG, bot.TCP_UNRELIABLE_MSG, "ICMP unavailable"):
            with self.subTest(why=why):
                self.clock.now = NOW
                rid = self.monitor(url="http://site.example.org")
                self.result = (None, why, None)
                self.minutes(180)
                self.assertEqual(self.rows(), [])  # nothing is written while checks are skipped
                self.result = (True, None, 5)
                self.minutes(3)
                self.assertEqual(self.rows(), [(rid, NOW - 30, NOW + 181 * 60, "unchecked")])
                report, text = self.drawn(rid)
                self.assertEqual(state_at(report.day, NOW + HOUR), graph.NO_DATA)
                self.assertEqual(state_at(report.day, NOW + 182 * 60), graph.UP)
                self.assertIn("(not checked)", text)
                database.delete_resource(CHAT, rid)

    def test_a_host_that_slept(self):
        rid = self.monitor(url="http://site.example.org")
        self.minutes(5)
        self.assertEqual(self.rows(), [])
        slept = self.clock.now
        self.clock.now += 8 * HOUR
        self.check()
        self.assertEqual(self.rows(), [(rid, slept, slept + 8 * HOUR, "unchecked")])
        report, _ = self.drawn(rid)
        self.assertEqual(state_at(report.day, slept + 4 * HOUR), graph.NO_DATA)
        self.assertEqual(report.day.no_data, 8 * HOUR)

    def test_a_new_monitor_skipped_for_days(self):
        rid = self.monitor(url="http://site.example.org", created=NOW - 3 * DAY, last_checked=None, status="unknown")
        self.result = (None, bot.NO_IPV6_MSG, None)
        self.check()
        self.result = (True, None, 5)
        self.check()
        report, _ = self.drawn(rid)
        self.assertEqual(state_at(report.month, NOW - 2 * DAY), graph.NO_DATA)

    def test_an_open_outage_is_not_downtime_while_checks_were_skipped(self):
        rid = self.monitor(url="http://site.example.org", status="down")
        self.down(rid, NOW - HOUR, None)
        self.clock.now += 5 * HOUR
        self.sql("UPDATE resources SET alert_state = 'down', last_changed = ? WHERE id = ?", NOW - HOUR, rid)
        self.result = (False, "Connection refused", None)
        self.check()
        report, _ = self.drawn(rid)
        self.assertEqual(state_at(report.day, NOW + 2 * HOUR), graph.NO_DATA)
        self.assertEqual(state_at(report.day, NOW - 40 * 60), graph.DOWN)

    def store(self, rid, is_up=True):
        row = database.get_resource_by_id(rid)
        database.record_check_results([bot._status_update_for(row, is_up, None if is_up else "refused")])

    def test_the_usual_time_between_results_is_not_a_gap(self):
        cases = [  # (check type, interval, down for, the longest ordinary time between two results)
            ("http", 60, 0, 75), ("http", 60, 0, 260), ("ping", 60, 0, 150), ("http", 3600, 0, 3800),
            ("http", 60, 2 * DAY, 315), ("http", 60, 8 * DAY, 915), ("http", 60, 15 * DAY, 3615), ("tls", 900, 0, 915)]
        for i, (kind, interval, down_for, apart) in enumerate(cases):
            with self.subTest(kind=kind, interval=interval, down_for=down_for, apart=apart):
                rid = self.monitor(url=f"http://{i}.example.org", kind=kind,
                                   status="down" if down_for else "up")
                self.sql("UPDATE resources SET interval = ?, last_changed = ?, last_checked = ? WHERE id = ?",
                         interval, int(self.clock.now) - down_for, int(self.clock.now), rid)
                for _ in range(3):
                    self.clock.now += apart
                    self.store(rid, not down_for)
                self.assertEqual(self.rows(), [])

    def test_peer_judged_results_on_the_vote_grid_are_not_gaps(self):
        rid = self.monitor(url="host.example.org:22", kind="tcp", status="down")
        self.sql("UPDATE resources SET alert_state = 'down', last_changed = ? WHERE id = ?", NOW - HOUR, rid)
        votes = [{"node_name": n, "status": "down", "latency_ms": None, "error_msg": "refused"} for n in "AB"]

        def judge():
            asyncio.run(bot._judge_by_peers(database.get_resources(CHAT), database.get_resources(CHAT)[0], "why"))

        with patch.multiple(bot, _quorum_resource_ids=AsyncMock(return_value={rid}),
                            collect_peer_votes=AsyncMock(return_value=votes), sync_chat_incident_state=AsyncMock()):
            for _ in range(3):
                self.clock.now += 600
                judge()
            self.assertEqual(self.rows(), [])
            self.clock.now += 2 * HOUR
            judge()
        self.assertEqual(len(self.rows()), 1)

    def test_the_caption_leaves_to_each_cause_what_it_explains(self):
        report = graph.build(NOW, [], [], [(NOW - 5 * DAY, NOW - 4 * DAY, "bot_stop"),
                                           (NOW - 5 * DAY - 120, NOW - 4 * DAY + 60, "unchecked"),
                                           (NOW - 2 * DAY, NOW - 2 * DAY + HOUR, "net"),
                                           (NOW - 2 * DAY - HOUR, NOW - 2 * DAY + HOUR, "unchecked")])
        self.assertEqual([g[:2] for g in report.gaps if g[2] == "unchecked"], [(NOW - 2 * DAY - HOUR, NOW - 2 * DAY)])
        self.assertEqual(report.month.no_data, DAY + 180 + 2 * HOUR)  # the numbers still use every gap

    def test_after_a_stop_the_caption_names_the_stop_only(self):
        rid = self.monitor(url="http://site.example.org", last_checked=NOW - 3 * HOUR)
        database.record_startup_gap()
        self.clock.now += 40
        self.check()
        report, text = self.drawn(rid)
        self.assertIn("(bot stopped)", text)
        self.assertNotIn("not checked", text)
        self.assertEqual(report.day.no_data, 3 * HOUR + 40)

    def test_writes_only_when_such_a_period_ends_at_production_size(self):
        ids = [self.monitor(url=f"http://{i}.example.org", last_checked=NOW) for i in range(200)]

        def one_pass():
            """(history_gaps inserts, transactions) of storing one result for every monitor."""
            rows = [database.get_resource_by_id(rid) for rid in ids]
            statements = []
            database._get_writer_conn().set_trace_callback(statements.append)
            try:
                for row in rows:
                    database.record_check_results([bot._status_update_for(row, True, None)])
            finally:
                database._get_writer_conn().set_trace_callback(None)
            return (sum("INSERT INTO history_gaps" in s for s in statements),
                    sum(s.strip().upper() == "COMMIT" for s in statements))

        for _ in range(10):  # ten ordinary minutes
            self.clock.now += 60
            self.assertEqual(one_pass(), (0, 200))
        self.clock.now += HOUR  # nothing stored for an hour
        self.assertEqual(one_pass(), (200, 200))  # inside the transactions that store the results
        self.clock.now += 60
        self.assertEqual(one_pass(), (0, 200))
        self.assertEqual(len(self.rows()), 200)


class TestNoAddressInTheCaption(_Command):
    def first_line(self, url, name, kind="http"):
        rid = self.monitor(url=url, name=name, kind=kind)
        message = self.reply(rid)
        bot._graph_chat_sent.clear()
        return message.text.split("\n")[0], rid

    def test_a_name_that_would_show_the_address_is_left_out(self):
        long_url = "https://site.example.org/" + "a" * 120
        for url, name, kind in (
                ("https://site.example.org/path?key=1", "https://site.example.org/path?key=1", "http"),
                (long_url, long_url[:database.MAX_NAME_LENGTH], "http"),
                ("host.example.org:22", "host.example.org:22", "tcp"),
                ("host.example.org", "host.example.org", "ping"),
                ("192.0.2.9", "192.0.2.9", "ping"),
                ("2001:db8::9", "2001:DB8:0::9", "ping"),
                ("[2001:db8::9]:22", "[2001:DB8:0::9]:22", "tcp"),
                ("smtp://mail.example.org", "SMTP://mail.example.org:25", "smtp"),
                ("https://docs.example.org", "Manual - docs.example.org", "http"),
                ("tls://inner.example.org@192.0.2.9:443", "inner.example.org", "tls")):
            with self.subTest(url=url, name=name):
                line, rid = self.first_line(url, name, kind)
                self.assertEqual(line, f"📈 Monitor (ID: {rid})")

    def test_a_name_is_kept(self):
        for url, name, kind in (("https://site.example.org", "My site", "http"),
                                ("host.example.org:22", "Пример 🚀", "tcp"),
                                ("http://10.example.org", "s", "http")):
            with self.subTest(name=name):
                line, rid = self.first_line(url, name, kind)
                self.assertEqual(line, f"📈 {name} (ID: {rid})")

    def test_added_without_a_name(self):
        with patch.object(bot, "is_safe_target_url", return_value=True), \
                patch.object(bot, "_monitor_sender", return_value=("user@example.org", True)):
            event = SimpleNamespace(msg=SimpleNamespace(chat_id=CHAT, from_id=10), payload="host.example.org:22")
            bot.add_command(self.client, 1, event)
        rid = database.get_resources(CHAT)[0]["id"]
        self.sql("UPDATE resources SET last_checked = ? WHERE id = ?", NOW, rid)
        self.assertNotIn("example.org", self.reply(rid).text)


class TestAfterARollback(_Db):
    """An older version pauses, resumes and re-adds without recording it; the next start catches up."""
    def test_a_pause_set_while_rolled_back(self):
        rid = self.monitor()
        self.sql("UPDATE resources SET maintenance_until = ? WHERE id = ?", NOW + 2 * HOUR, rid)
        database.init_db()
        database.init_db()
        self.assertEqual(self.gaps(), [(rid, NOW, NOW + 2 * HOUR, "pause")])

    def test_a_resume_while_rolled_back(self):
        rid = self.monitor()
        database.set_resource_maintenance(CHAT, rid, NOW + 2 * DAY)
        self.sql("UPDATE resources SET maintenance_until = 0 WHERE id = ?", rid)
        self.clock.now += 600
        database.init_db()
        self.assertEqual(self.gaps(), [(rid, NOW, NOW + 600, "pause")])

    def test_a_chat_added_back_while_rolled_back(self):
        rid = self.monitor()
        database.set_chat_abandoned(CHAT, NOW - DAY)
        self.sql("UPDATE chats SET abandoned_at = NULL")
        database.init_db()
        self.assertEqual(self.gaps(), [(rid, NOW - DAY, NOW, "chat")])

    def test_a_chat_removed_while_rolled_back(self):
        rid = self.monitor()
        database.get_or_create_chat_token(CHAT)
        self.sql("UPDATE chats SET abandoned_at = ?", NOW - DAY)
        database.init_db()
        self.assertEqual(self.gaps(), [(rid, NOW - DAY, database._OPEN_GAP, "chat")])

    def test_an_ordinary_restart_changes_nothing(self):
        rid, other = self.monitor(), self.monitor(url="https://two.example.org", chat=OTHER_CHAT)
        database.set_resource_maintenance(CHAT, rid, NOW + HOUR)
        database.set_chat_abandoned(OTHER_CHAT, NOW - DAY)
        before = self.gaps()
        self.clock.now += 600
        database.init_db()
        self.assertEqual(self.gaps(), before)


if __name__ == "__main__":
    unittest.main()
