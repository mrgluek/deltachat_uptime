"""3.2.1: a target that fails only on this node while the quorum overrules it (a node with a bad source address,
the node marked unstable) no longer starts a fresh vote to all peers on every failed check. The scale test replays
the incident with the real check path (check_group_task, quorum, alert state, database) on a simulated clock:
150 targets, 8 peers, 21 targets failing only locally with a check cycle of 175 s (60 s interval plus two 30 s
retries and the timeouts) for an hour while all peers answer UP."""
import asyncio
import os
import sys
import time as real_time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import bot
import database

TEST_DB = "test_uptime_release_321.db"
CHAT = 100
CYCLE = 175       # seconds between two checks of a failing target
NODES = [f"N{i}" for i in range(8)]
LONE = 21
TARGETS = 150


class Clock:
    """bot.time with a clock the test moves; everything else is the real time module."""
    def __init__(self):
        self.now = 1_800_000_000.0

    def time(self):
        return self.now

    def monotonic(self):
        return self.now - 1_799_000_000.0

    def __getattr__(self, name):
        return getattr(real_time, name)


def peer(node, status):
    return {"node_name": node, "status": status, "latency_ms": 50 if status == "up" else None,
            "error_msg": None if status == "up" else "timeout"}


class Base(unittest.TestCase):
    def setUp(self):
        self.orig_db = database.DB_PATH
        database.close_db()
        database.DB_PATH = TEST_DB
        database.init_db()
        for state in (bot._alert_streaks, bot._vote_cache, bot._lone_failure_backoff, bot._node_unstable_until,
                      bot._node_unstable_since, bot._node_outliers, bot._degraded_notify_queue):
            state.clear()
        self.orig_dc_bot, self.orig_accid = bot.dc_bot_instance, bot.dc_accid
        bot.dc_bot_instance, bot.dc_accid = None, None
        database.set_local_node_name("DE")
        database.set_config("admin_chat_id", str(CHAT))
        for i, node in enumerate(NODES):
            database.add_or_update_peer(f"{node.lower()}@example.org", node, 200 + i)
        self.clock = Clock()
        self.peers_status = "up"
        self.asks = []           # (time, url) of every vote asked for
        self.local_down = set()  # urls that fail on this node

    def tearDown(self):
        bot.dc_bot_instance, bot.dc_accid = self.orig_dc_bot, self.orig_accid
        database.close_db()
        database.DB_PATH = self.orig_db
        for suffix in ["", "-wal", "-shm"]:
            if os.path.exists(TEST_DB + suffix):
                os.remove(TEST_DB + suffix)

    async def _ask(self, target, reporter=None, *, urgent=True):
        self.asks.append((self.clock.now, target["url"]))
        return [peer(n, self.peers_status) for n in NODES]

    async def _single(self, target, session=None):
        return (False, "timeout", None) if target["url"] in self.local_down else (True, None, 20)

    def check(self, url):
        group = [r for r in database.get_resources(CHAT) if r["url"] == url]
        with patch("bot.time", self.clock), \
             patch("bot.asyncio.sleep", AsyncMock()), \
             patch("bot.run_single_check", self._single), \
             patch("bot.check_host_internet_connectivity", AsyncMock(return_value=True)), \
             patch("bot.request_peer_cross_checks_batched", self._ask), \
             patch("bot._queue_degraded_notice"), \
             patch("bot.handle_check_result", AsyncMock()):
            asyncio.run(bot.check_group_task(group, asyncio.Semaphore(1)))

    def state(self, url):
        r = next(r for r in database.get_resources(CHAT) if r["url"] == url)
        return r["status"], r["alert_state"]

    def mark_local_unstable(self):
        bot._node_unstable_until["DE"] = self.clock.now + 86400


class TestLoneFailureBackoff(Base):
    def setUp(self):
        super().setUp()
        self.url = "http://lone.example.org"
        database.add_resource(CHAT, self.url, "Lone", "http")
        self.local_down = {self.url}
        self.mark_local_unstable()

    def run_checks(self, count, cycle=CYCLE):
        for _ in range(count):
            self.check(self.url)
            self.clock.now += cycle

    def test_asks_follow_the_steps(self):
        self.run_checks(8)
        gaps = [round(b[0] - a[0]) for a, b in zip(self.asks, self.asks[1:])]
        # 1st vote at once, 2nd at the next check (the 120 s step is over after 175 s), then every 2nd check (300 s step)
        self.assertEqual(gaps, [175, 350, 350, 350])
        self.assertEqual(self.state(self.url), ("up", "up"))

    def test_short_cycle_reuses_inside_the_step(self):
        self.run_checks(12, cycle=70)
        gaps = [round(b[0] - a[0]) for a, b in zip(self.asks, self.asks[1:])]
        self.assertEqual(gaps, [140, 350])  # checks every 70 s: the 120 s step covers one check, the 300 s step four

    def test_local_success_resets(self):
        self.run_checks(3)
        asks = len(self.asks)
        self.local_down.clear()
        self.check(self.url)
        self.assertEqual(len(self.asks), asks)
        self.assertNotIn(bot._cross_check_key({"url": self.url, "type": "http"}), bot._lone_failure_backoff)
        self.local_down = {self.url}
        self.clock.now += 10
        self.check(self.url)
        self.assertEqual(len(self.asks), asks + 1)  # a new failure votes at once

    def test_quorum_agreeing_with_the_failure_votes_every_check_and_alerts(self):
        self.run_checks(2)
        self.peers_status = "down"
        before = len(self.asks)
        self.clock.now += 400  # past the step: the next failed check votes and the target goes DOWN in that check
        self.check(self.url)
        self.assertEqual(len(self.asks), before + 1)
        self.assertEqual(self.state(self.url)[0], "down")
        self.assertEqual(self.asks[-1][0], self.clock.now)

    def test_genuine_outage_first_vote_is_at_once(self):
        url = "http://real.example.org"
        database.add_resource(CHAT, url, "Real", "http")
        self.peers_status = "down"
        self.local_down.add(url)
        self.check(url)
        self.assertEqual([a for a in self.asks if a[1] == url], [(self.clock.now, url)])
        self.assertEqual(self.state(url), ("down", "down"))

    def test_outage_during_backoff_waits_at_most_one_step(self):
        self.run_checks(3)             # votes at 0, 175, then the 300 s step reuses the check at 350
        outage = self.clock.now - CYCLE + 1   # peers fail right after the check that reused the answers
        self.peers_status = "down"
        delay = None
        for _ in range(6):
            self.check(self.url)
            if self.state(self.url)[0] == "down":
                delay = self.clock.now - outage
                break
            self.clock.now += CYCLE
        self.assertIsNotNone(delay)
        # No peer report: without the back-off the first failed check after the outage (CYCLE away) decides;
        # with it at most one step more (300 s plus one cycle in all)
        self.assertLessEqual(delay, CYCLE + bot.LONE_FAILURE_REVOTE_STEPS[-1])
        self.assertLessEqual(bot.LONE_FAILURE_REVOTE_STEPS[-1], 300)

    def peer_reports_down(self, url):
        now = int(self.clock.now)
        return bot.note_peer_reported_down(NODES[0], [{"url": url, "status": "down", "last_checked": now,
                                                       "received_at": now}])

    def test_peer_down_report_ends_the_backoff_at_once(self):
        self.run_checks(3)             # votes at 0 and 175; the check at 350 reuses the answers
        self.assertEqual(len(self.asks), 2)
        self.clock.now -= CYCLE - 5    # the peers fail, their report arrives 5 s after the reusing check
        self.peers_status = "down"
        self.assertEqual(self.peer_reports_down(self.url), 1)
        self.clock.now += CYCLE - 5    # the next failed check, one cycle after the one that reused
        self.check(self.url)
        # No later than 3.1.2, which decided at this same check, plus the telemetry lag (the report came before it)
        self.assertEqual(len(self.asks), 3)
        self.assertEqual(self.asks[-1][0], self.clock.now)
        self.assertEqual(self.state(self.url)[0], "down")

    def test_a_report_older_than_the_vote_does_not_end_the_backoff(self):
        self.run_checks(1)
        self.assertEqual(self.peer_reports_down(self.url), 1)   # the report is before the next vote
        self.clock.now += 1
        self.run_checks(2)             # a vote at the 2nd check (answers UP) is newer than the report; the 3rd reuses
        self.assertEqual(len(self.asks), 2)

    def test_settings_change_forgets_the_backoff(self):
        self.run_checks(3)
        asks = len(self.asks)
        database.set_config("peer_share_scope", "all")   # bumps quorum_generation
        self.check(self.url)
        self.assertEqual(len(self.asks), asks + 1)

    def test_prune_removes_deleted_targets(self):
        self.run_checks(2)
        self.assertEqual(len(bot._lone_failure_backoff), 1)
        bot.prune_lone_failure_backoff([])
        self.assertEqual(len(bot._lone_failure_backoff), 0)
        bot.prune_lone_failure_backoff(database.get_resources(CHAT))


class TestIncidentAtScale(Base):
    """150 targets, 8 peers, 21 failing only locally for an hour, all peers answer UP."""

    def setUp(self):
        super().setUp()
        self.urls = [f"http://t{i}.example.org" for i in range(TARGETS)]
        for u in self.urls:
            database.add_resource(CHAT, u, u[7:], "http")
        self.local_down = set(self.urls[:LONE])
        self.mark_local_unstable()

    def test_votes_and_mails_per_hour(self):
        start = self.clock.now
        cpu0 = real_time.process_time()
        end = start + 3600
        offsets = {u: (i * 7) % CYCLE for i, u in enumerate(self.urls)}
        due = {u: start + offsets[u] for u in self.urls}
        passes = 0
        while True:
            u = min(due, key=due.get)
            if due[u] >= end:
                break
            self.clock.now = due[u]
            self.check(u)
            passes += 1
            due[u] += CYCLE if u in self.local_down else 60
        cpu = real_time.process_time() - cpu0
        asks = len(self.asks)
        per_target = [sum(1 for a in self.asks if a[1] == u) for u in self.urls[:LONE]]
        print(f"\n[3.2.1 scale] checks={passes} vote asks/h={asks} (max per target {max(per_target)}) "
              f"mails/h (8 peers, one target per round)={asks * len(NODES)} cpu={cpu:.1f}s ({cpu / passes * 1000:.1f} ms/check)")
        self.assertEqual(sum(1 for a in self.asks if a[1] in self.urls[LONE:]), 0)
        # Before: every failed check, 21 x 20.6 = ~430 an hour. After: one in two at the 300 s step, ~10 per target
        self.assertLessEqual(asks, LONE * 13)
        self.assertLessEqual(asks * len(NODES), LONE * 13 * len(NODES))
        for u in self.urls[:LONE]:
            self.assertEqual(self.state(u), ("up", "up"))

    def test_real_outage_among_lone_failures_is_not_delayed(self):
        for _ in range(3):
            for u in self.urls[:LONE]:
                self.check(u)
                self.clock.now += 1
            self.clock.now += CYCLE
        real = "http://realdown.example.org"
        database.add_resource(CHAT, real, "Real", "http")
        self.local_down.add(real)
        self.peers_status = "down"
        before = len(self.asks)
        self.check(real)
        self.assertEqual(self.asks[before:], [(self.clock.now, real)])
        self.assertEqual(self.state(real), ("down", "down"))


class Release(unittest.TestCase):
    def test_version_has_a_changelog_section(self):
        self.assertGreaterEqual(tuple(map(int, bot.VERSION.split("."))), (3, 2, 1))
        self.assertIn("## [3.2.1]", (Path(__file__).resolve().parents[1] / "CHANGELOG.md").read_text())


if __name__ == "__main__":
    unittest.main()
