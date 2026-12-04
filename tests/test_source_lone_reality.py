"""What 3.3.0 really does for a relay this node cannot reach while its peers can (read-only investigation).

Drives the real path (check_group_task, quorum, alert state, database) with 8 fake peers that answer UP and a
local check that fails, on a simulated clock, with the scheduler's due rules (regular interval, vote grid), and
asks the source code path (sources.compose with bot._source_row_interval) what it would answer at every second.
Run with REPORT=1 to print the tables."""
import asyncio
import collections
import json
import os
import sys
import time as real_time
import unittest
from unittest.mock import AsyncMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import bot
import database
import sources
from tests.test_release_321 import Clock, NODES, peer

TEST_DB = "test_uptime_source_lone.db"
CHAT = 100
HOST = "relay.example.org"
URL = f"{HOST}:443"
REPORT = bool(os.environ.get("REPORT"))
ATTEMPT = int(os.environ.get("ATTEMPT", "10"))   # seconds one failing attempt takes (the connect timeout is 10)


class FakeClock(Clock):
    def sleep_advance(self, seconds):
        self.now += seconds


class Sim(unittest.TestCase):
    def setUp(self):
        self.orig_db = database.DB_PATH
        database.close_db()
        database.DB_PATH = TEST_DB
        database.init_db()
        for state in (bot._alert_streaks, bot._vote_cache, bot._lone_failure_backoff, bot._node_unstable_until,
                      bot._node_unstable_since, bot._node_outliers, bot._degraded_notify_queue, bot._peer_suspects):
            state.clear()
        self.orig_dc = bot.dc_bot_instance, bot.dc_accid
        bot.dc_bot_instance, bot.dc_accid = None, None
        database.set_local_node_name("DE")
        database.set_config("admin_chat_id", str(CHAT))
        self.peers_up = True
        self.peers_status = "up"   # what the peers answer
        self.attempt = ATTEMPT
        self.fail_votes = True     # 3.3.2 answer rules (False: the 3.3.0 ones)
        for i, node in enumerate(NODES):
            database.add_or_update_peer(f"{node.lower()}@example.org", node, 200 + i)
        self.clock = FakeClock()
        self.asks = []        # (time, grid?) per vote asked
        self.checks = []      # (start, end, grid?)
        self.snapshots = []   # (time, row) after each check
        self.local_up = False
        self.unstable = False
        self.bootstrap = None

    def tearDown(self):
        bot.dc_bot_instance, bot.dc_accid = self.orig_dc
        database.close_db()
        database.DB_PATH = self.orig_db
        for suffix in ["", "-wal", "-shm"]:
            if os.path.exists(TEST_DB + suffix):
                os.remove(TEST_DB + suffix)

    # -- fakes -------------------------------------------------------------
    async def _ask(self, target, reporter=None, *, urgent=True):
        self.asks.append((self.clock.now, bot._vote_check.get() not in (None, False)))
        return [peer(n, self.peers_status) for n in NODES] if self.peers_up else []

    async def _single(self, target, session=None):
        self.clock.now += self.attempt
        return (True, None, 20) if self.local_up else (False, "timeout", None)

    async def _sleep(self, seconds, *a, **k):
        self.clock.now += seconds

    def _patches(self):
        return (patch("bot.time", self.clock), patch("database.time", self.clock),
                patch("bot.asyncio.sleep", self._sleep),
                patch("bot.run_single_check", self._single),
                patch("bot.check_host_internet_connectivity", AsyncMock(return_value=True)),
                patch("bot.request_peer_cross_checks_batched", self._ask),
                patch("bot._queue_degraded_notice"),
                patch("bot.handle_check_result", AsyncMock()))

    def row(self):
        return next(r for r in database.get_all_resources() if r["url"] == URL)

    def source_row(self):
        """The monitor as a source request reads it (with this node's own latest measurement)."""
        rows, _ = database.get_source_monitors([URL], (), database.get_local_node_name() if self.fail_votes else None)
        return rows[0]

    def add(self, interval):
        database.add_resource(CHAT, URL, "Relay", "tcp", interval)

    # -- scheduler model: the due rules of monitoring_scheduler_loop, one monitor ---------------------------
    def run_for(self, seconds, interval):
        end = self.clock.now + seconds
        retry_at, last_done = {}, 0
        if self.bootstrap is None:
            self.bootstrap = bot._vote_grid_tick(self.clock.now, bot.QUORUM_REVOTE_INTERVAL)
        ps = self._patches()
        for p in ps:
            p.start()
        try:
            while self.clock.now < end:
                if self.unstable:
                    bot._node_unstable_until["DE"] = self.clock.now + 86400
                now = int(self.clock.now)
                r = self.row()
                vote_now = now  # jitter 0
                ticks = bot._due_vote_grid_ticks([r], vote_now, self.clock.monotonic(), self.bootstrap, retry_at)
                grid_ids = set()
                if ticks:
                    grid_ids = asyncio.run(bot._quorum_resource_ids([r]))
                    key = bot._cross_check_key(r)
                    if r["id"] not in grid_ids:
                        retry_at[key] = bot._vote_grid_tick(vote_now + 1, bot.QUORUM_REVOTE_INTERVAL)
                if grid_ids and vote_now >= self.bootstrap:
                    self.bootstrap = bot._vote_grid_tick(vote_now + 1, bot.QUORUM_REVOTE_INTERVAL)
                ivl = bot.effective_check_interval(max(10, r["interval"] or 60), r["status"], r.get("last_changed"), now)
                last = max(r["last_checked"] or 0, last_done)
                slot = ((r["id"] * 11) % ivl) // 5
                cur = (now % ivl) // 5
                due = (cur == slot) if last == 0 else (now - last >= ivl and (cur == slot or now - last >= ivl + 15))
                if r["id"] in grid_ids:
                    key = bot._cross_check_key(r)
                    retry_at[key] = bot._vote_grid_tick(vote_now + 1, bot.QUORUM_REVOTE_INTERVAL)
                    self._check(r, grid=bot._GridVoteCheck(ticks[key], [], asyncio.Event()))
                    last_done = int(self.clock.now)
                elif due:
                    self._check(r, grid=False)
                    last_done = int(self.clock.now)
                else:
                    self.clock.now += 5
        finally:
            for p in reversed(ps):
                p.stop()

    def _check(self, r, grid):
        start = self.clock.now
        token = bot._vote_check.set(grid)
        try:
            async def go():
                await bot.check_group_task([r], asyncio.Semaphore(1))
            asyncio.run(go())
        finally:
            bot._vote_check.reset(token)
        end = self.clock.now
        self.checks.append((start, end, bool(grid)))
        row = self.source_row()
        row["_seen"] = bot._source_vote_seen(row)  # the memory state at that moment, for the answers given until the next check
        self.snapshots.append((end, row))

    # -- what a source gets -------------------------------------------------------------------------------
    def answer(self, row, now):
        req = sources.Request("0" * 16, int(now), int(now) + 60, "cmping", [HOST], ["tcp443"])
        plans, _ = sources.plan_request(req, lambda h: True)
        res = sources.compose(plans, [row], "DE", now, bot._source_row_interval, fail_votes=self.fail_votes,
                              failed_window=bot.failed_check_window, vote_seen=lambda r: r.get("_seen", True))[0]
        check = res["checks"][0]
        return res["verdict"], res["voters"], check["age"], [(n, s) for n, s, *_ in check["regions"]]

    def answers_between(self, t0, t1):
        """verdict statistics for every second in [t0, t1) from the stored row at that moment."""
        stats, maxage, voters, regions, samples = collections.Counter(), 0, collections.Counter(), collections.Counter(), []
        snaps = [s for s in self.snapshots if s[0] <= t1]
        for t in range(int(t0), int(t1)):
            row = None
            for ts, snap in snaps:
                if ts <= t:
                    row = snap
            if row is None:
                continue
            verdict, nv, age, reg = self.answer(row, t)
            stats[verdict] += 1
            if verdict != "unknown":
                maxage = max(maxage, age)
                voters[nv] += 1
                regions[tuple(sorted(collections.Counter(s for _, s in reg).items()))] += 1
        return stats, maxage, voters, regions

    def window(self, label, interval, hours=1):
        t0 = self.clock.now
        a0, c0 = len(self.asks), len(self.checks)
        s0 = len(self.snapshots)
        self.run_for(hours * 3600, interval)
        t1 = self.clock.now
        asks, checks = self.asks[a0:], self.checks[c0:]
        row = self.row()
        stats, maxage, voters, regions = self.answers_between(t0, t1)
        total = sum(stats.values()) or 1
        out = dict(label=label, row=(row["status"], row["alert_state"], bool(row["last_votes"])),
                   checks=len(checks), grid_checks=sum(1 for c in checks if c[2]), votes=len(asks),
                   grid_votes=sum(1 for a in asks if a[1]),
                   dur=round(sum(c[1] - c[0] for c in checks) / max(1, len(checks))),
                   verdicts={k: round(100 * v / total) for k, v in stats.items()}, maxage=maxage,
                   voters=dict(voters), regions=dict(regions))
        if REPORT:
            print(out)
        return out

    def scenario(self, interval, unstable):
        self.unstable = unstable
        self.add(interval)
        res = [self.window("first hour", interval)]
        for label, jump in (("day 1", 86400), ("day 7", 7 * 86400 - 86400), ("day 14", 7 * 86400)):
            self.clock.now += jump - 7200 if label == "day 1" else jump
            self.bootstrap = None
            bot._vote_cache.clear()  # a vote tick from before the jump would be replayed tick by tick
            self.run_for(3600, interval)  # one hour to settle after the jump (a vote tick from before it would be stale)
            res.append(self.window(label, interval))
        return res


class TestLonePeers(Sim):
    def assert_a(self, res):
        """one blocked relay, node not unstable: DEGRADED by quorum, the answer carries the nine votes."""
        for w in res[1:]:
            self.assertEqual(w["row"], ("up", "degraded", True))
            self.assertEqual(w["verdicts"], {"degraded": 100})
            self.assertEqual(w["voters"], {9: 3600})
            self.assertEqual(w["regions"], {(("down", 1), ("up", 8)): 3600})
            self.assertEqual(w["grid_votes"], 6)  # 600 s step
        self.assertEqual(set(res[0]["voters"]), {9})  # also while the first two votes confirm it

    def assert_b(self, res):
        """many blocked relays, node unstable: stored up/up; the answer is from the votes: 8 voters (the masked local
        vote is none), the local node shown as unknown."""
        for w in res:
            self.assertEqual(w["row"], ("up", "up", True))
            self.assertEqual(w["verdicts"], {"up": 100})
            self.assertEqual(set(w["voters"]), {8})
            self.assertEqual(w["regions"], {(("unknown", 1), ("up", 8)): sum(w["voters"].values())})

    def test_one_blocked_relay_node_not_unstable_60(self):
        res = self.scenario(60, False)
        self.assert_a(res)
        if REPORT:
            print("A60", res, [(c.step, c.decision) for c in bot._vote_cache.values()])

    def test_one_blocked_relay_node_not_unstable_300(self):
        res = self.scenario(300, False)
        self.assert_a(res)
        if REPORT:
            print("A300", res)

    def test_many_blocked_relays_node_unstable_60(self):
        res = self.scenario(60, True)
        self.assert_b(res)
        if REPORT:
            print("B60", res)

    def test_many_blocked_relays_node_unstable_300(self):
        res = self.scenario(300, True)
        self.assert_b(res)
        if REPORT:
            print("B300", res)


    def test_3_3_0_answered_such_relays_with_one_local_voter(self):
        self.fail_votes = False
        res = self.scenario(300, True)
        for w in res:
            self.assertEqual(set(w["voters"]), {1})
            self.assertEqual(w["regions"], {(("up", 1),): sum(w["voters"].values())})


class TestRelayDiesForEveryone(Sim):
    """No relay that is down for all voters keeps answering up or degraded beyond one revote step plus the
    freshness limit: the stored peer votes can be as old as the cached vote, and the next vote after the relay died
    turns the monitor down (case A: grid step 600 s; case B: lone-failure step 300 s). The death is tried at several
    points of the voting cycle; the worst one is the bound."""

    VOTE_WAIT = bot.CROSS_CHECK_BATCH_WINDOW + bot.CROSS_CHECK_BATCH_TIMEOUT + 5  # a vote that is waited for, at most
    # Case A, worst case: step 2 of the vote cache rounds `anchor + 600` up to a multiple of 600, so once after each
    # change of decision (the first quarter hour of a partial outage) the gap between two votes is 900 s, not 600 s.
    A_BOUND = int(1.5 * bot.QUORUM_REVOTE_STEPS[-1] + VOTE_WAIT)

    def dies(self, interval, unstable, warm, offsets):
        """Death `offset` seconds after `warm` seconds of steady state (warm 0: the relay starts failing for this node
        at the start, and dies for everyone `offset` seconds later). Returns the worst last up/degraded answer."""
        worst = 0
        step = 300 if unstable else 600
        bound = (step + sources.failing_limit(interval, bot.failed_check_window("tcp"))) if unstable else self.A_BOUND
        for offset in offsets:
            self.tearDown()
            self.setUp()
            self.unstable = unstable
            self.add(interval)
            self.run_for(warm + offset, interval)
            if warm:
                before = self.source_row()
                self.assertEqual((before["status"], before["alert_state"]), ("up", "up" if unstable else "degraded"))
            died = self.clock.now
            self.peers_status = "down"
            self.run_for(bound + 600, interval)
            snaps = [s for s in self.snapshots if s[0] >= died - 3600]
            last_alive = first_down = None
            for t in range(int(died), int(self.clock.now)):
                earlier = [snap for ts, snap in snaps if ts <= t]
                if not earlier:
                    continue  # no check has run yet
                verdict, voters, age, _ = self.answer(earlier[-1], t)
                if verdict in ("up", "degraded"):
                    last_alive = t
                elif verdict == "down" and first_down is None:
                    first_down = t
                if t >= died + bound:
                    self.assertEqual(verdict, "down", f"offset {offset}: still {verdict} at {t - died} s")
            self.assertIsNotNone(first_down, f"offset {offset}: never answered down")
            worst = max(worst, (last_alive or died) - died)
        if REPORT:
            print("dies", interval, "B" if unstable else "A", "warm", warm, "last up/degraded answer at most", worst,
                  "s after the death; bound", bound)
        self.assertLessEqual(worst, bound)
        return worst

    STEADY = (2 * 3600, range(0, 700, 60))
    EARLY = (0, range(0, 1230, 30))  # the first 20 minutes: covers the 120/300/600 s vote steps and their gaps

    def test_case_a_60(self):
        self.dies(60, False, *self.STEADY)

    def test_case_a_300(self):
        self.dies(300, False, *self.STEADY)

    def test_case_b_60(self):
        self.dies(60, True, *self.STEADY)

    def test_case_b_300(self):
        self.dies(300, True, *self.STEADY)

    def test_case_a_60_early_outage(self):
        self.dies(60, False, *self.EARLY)

    def test_case_a_300_early_outage(self):
        self.dies(300, False, *self.EARLY)

    def test_case_b_60_early_outage(self):
        self.dies(60, True, *self.EARLY)

    def test_case_b_300_early_outage(self):
        self.dies(300, True, *self.EARLY)


class TestRestart(Sim):
    """After a restart a monitor in partial outage still carries the votes of the last process; its fresh last_checked
    would make them look current. It has no answer until the first vote of the new process has run."""

    def restart(self):
        bot._vote_cache.clear()
        bot._lone_failure_backoff.clear()
        self.bootstrap = None
        self.clock.now = self.clock.now // 120 * 120 + 20  # the bootstrap vote tick is 100 s after the start

    def test_no_up_or_degraded_answer_from_votes_of_the_last_process(self):
        for fail_votes, expect_old in ((True, False), (False, True)):
            with self.subTest(fail_votes=fail_votes):
                self.tearDown()
                self.setUp()
                self.fail_votes = fail_votes
                self.add(60)
                self.run_for(2 * 3600, 60)
                self.peers_status = "down"      # the relay dies while the bot is down
                self.clock.now += 3600
                self.restart()
                first = len(self.snapshots)
                t0 = self.clock.now
                self.run_for(600, 60)
                answers = []
                snaps = self.snapshots[first:]
                for t in range(int(t0), int(self.clock.now)):
                    seen = [snap for ts, snap in snaps if ts <= t]
                    if seen:
                        answers.append(self.answer(seen[-1], t)[0])
                old_votes = [a for a in answers[:100] if a == "degraded"]
                if REPORT:
                    print("restart, fail_votes", fail_votes, "degraded answers from old votes in the first 100 s:", len(old_votes))
                self.assertEqual(bool(old_votes), expect_old)
                self.assertIn("down", answers)  # the first vote turns it down


class TestFreshness(Sim):
    """The limit for an up or degraded answer: 2 * interval + 60 for a healthy monitor; for a monitor whose own check
    fails, what a failing check adds (derived from the retry and timeout constants), at most 300 s at a 60 s interval."""

    def test_limits_per_check_type_for_a_60_s_monitor(self):
        got = {t: sources.failing_limit(60, bot.failed_check_window(t)) for t in ("tcp", "smtp", "imaps", "http", "ping")}
        if REPORT:
            print("limits at 60 s", got, "window", {t: bot.failed_check_window(t) for t in got})
        self.assertEqual(got, {"tcp": 260, "smtp": 260, "imaps": 260, "http": 260, "ping": 197})
        self.assertTrue(all(180 <= v <= 300 for v in got.values()))
        # a slow type cannot pass the cap, and no interval gets more than a 300 s monitor does
        self.assertEqual(sources.failing_limit(60, 10_000), 300)
        self.assertEqual(sources.failing_limit(300, 10_000), 660)
        self.assertEqual(sources.failing_limit(300, bot.failed_check_window("http")), 660)
        self.assertEqual(sources.failing_limit(120, 10_000), 300)

    def steady(self, interval, unstable, attempt, local_up=False):
        self.attempt = attempt
        self.unstable = unstable
        self.local_up = local_up
        self.add(interval)
        self.run_for(2 * 3600, interval)

    def test_slow_failing_60_s_monitors_are_never_unknown_in_an_hour(self):
        for unstable in (False, True):
            for attempt in (10, 20, 30):
                with self.subTest(case="B" if unstable else "A", attempt=attempt):
                    self.tearDown()
                    self.setUp()
                    self.steady(60, unstable, attempt)
                    t0 = self.clock.now
                    self.run_for(3600, 60)
                    stats, maxage, voters, regions = self.answers_between(t0, self.clock.now)
                    if REPORT:
                        print("slow", "B" if unstable else "A", attempt, dict(stats), "max age", maxage, dict(voters))
                    self.assertEqual(set(stats), {"degraded" if not unstable else "up"})
                    self.assertTrue(all(v >= 8 for v in voters))
                    self.assertLessEqual(maxage, sources.failing_limit(60, bot.failed_check_window("tcp")))

    def test_a_failing_monitor_whose_checks_stopped_becomes_unknown_after_its_limit(self):
        """Case B (up/up) retries, so it gets the derived limit; case A (in alert) never retries: 2 * interval + 60."""
        limit = sources.failing_limit(60, bot.failed_check_window("tcp"))
        for unstable, wanted in ((False, 180), (True, limit)):
            with self.subTest(case="B" if unstable else "A"):
                self.tearDown()
                self.setUp()
                self.steady(60, unstable, 10)
                end, row = self.snapshots[-1]
                last = row["last_checked"]
                self.assertNotEqual(self.answer(row, last + wanted)[0], "unknown")
                self.assertEqual(self.answer(row, last + wanted + 1)[0], "unknown")

    def test_only_a_row_that_retries_gets_the_longer_limit(self):
        window = bot.failed_check_window("tcp")
        base = dict(type="tcp", url=URL, status="up", interval=60, maintenance_until=0, last_checked=1000,
                    local_status="down", local_checked=1000, last_latency_ms=None,
                    last_votes=json.dumps([{"node": "DE", "status": "down", "local": True}, {"node": "N0", "status": "up"},
                                           {"node": "N1", "status": "up"}]))
        for alert, age, usable in (("up", 200, True), ("up", 261, False), ("degraded", 200, False), ("degraded", 180, True)):
            with self.subTest(alert=alert, age=age):
                row = dict(base, alert_state=alert)
                why = sources._usable_row(row, 1000 + age, None, window and bot.failed_check_window)
                self.assertEqual(why is None, usable)

    def test_a_healthy_60_s_monitor_is_unknown_after_180_s(self):
        self.steady(60, False, 10, local_up=True)
        end, row = self.snapshots[-1]
        self.assertEqual(self.answer(row, row["last_checked"] + 180)[:2], ("up", 1))
        self.assertEqual(self.answer(row, row["last_checked"] + 181)[0], "unknown")


class TestDownWithAlertUp(Sim):
    """Which real paths leave status down with alert_state up."""

    def seed(self, **fields):
        self.add(60)
        with database._writer_transaction() as conn:
            conn.execute("UPDATE resources SET status='down', alert_state='up', last_changed=?, last_checked=? WHERE url=?",
                         (int(self.clock.now) - 20 * 86400, int(self.clock.now) - 100, URL))
            for k, v in fields.items():
                conn.execute(f"UPDATE resources SET {k}=? WHERE url=?", (v, URL))

    def one_check(self):
        for p in self._patches():
            p.start()
        try:
            self._check(self.row(), grid=False)
        finally:
            patch.stopall()
        r = self.row()
        return r["status"], r["alert_state"]

    def test_legacy_row_with_peers_up_waits_for_the_grid_vote(self):
        self.seed()
        state = self.one_check()
        first_answer = self.answer(self.source_row(), self.clock.now)
        self.run_for(1200, 60)
        r = self.row()
        if REPORT:
            print("legacy, peers up -> after one regular check", state, first_answer, "after 20 min", (r["status"], r["alert_state"]),
                  self.answer(self.source_row(), self.clock.now))
        # a regular check of a monitor in alert waits for the grid vote (quorum_waiting): nothing changes at first
        self.assertEqual(state, ("down", "up"))

    def test_peers_unavailable_local_mode_keeps_down_down(self):
        self.seed()
        self.peers_up = False
        with database._writer_transaction() as conn:
            conn.execute("DELETE FROM peers")
        database.quorum_generation += 1
        state = self.one_check()
        if REPORT:
            print("no peers ->", state)
        self.assertEqual(state, ("down", "down"))

    def test_maintenance_keeps_the_row_as_it_was(self):
        self.seed(maintenance_until=int(self.clock.now) + 3600)
        state = self.one_check()
        if REPORT:
            print("maintenance ->", state, self.answer(self.source_row(), self.clock.now))
        self.assertEqual(state, ("down", "up"))


if __name__ == "__main__":
    unittest.main()
