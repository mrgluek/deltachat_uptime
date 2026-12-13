"""Runtime ICMP self-test (3.3.4): a node whose echoes never arrive while TCP works abstains on ping targets."""
import asyncio
import logging
import os
import sys
import unittest
from unittest.mock import AsyncMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import bot


class _Base(unittest.TestCase):
    def setUp(self):
        self.saved = (bot._ping_reliable, bot._icmp_selftest_ok, bot._icmp_selftest_at,
                      bot._icmp_selftest_task, bot._icmp_selftest_runs)
        bot._ping_reliable = True
        bot._icmp_selftest_ok = None
        bot._icmp_selftest_at = None
        bot._icmp_selftest_task = None
        bot._icmp_selftest_runs = 0
        env = patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        for k in ("PING_RELIABLE", "PING_ON_DOCKER_DESKTOP"):
            os.environ.pop(k, None)

    def tearDown(self):
        (bot._ping_reliable, bot._icmp_selftest_ok, bot._icmp_selftest_at,
         bot._icmp_selftest_task, bot._icmp_selftest_runs) = self.saved


def _series(answers):
    async def fake(ip, count=bot.PING_COUNT):
        return ([0.015] * count, None) if answers else ([], None)
    return fake


class TestSelfTestPass(_Base):
    def test_icmp_answers(self):
        with patch.object(bot, "ping_series", _series(True)):
            self.assertIs(asyncio.run(bot.icmp_selftest_pass()), True)

    def test_icmp_dead_tcp_works(self):
        with patch.object(bot, "ping_series", _series(False)), \
                patch.object(bot, "_anchor_tcp_ok", AsyncMock(return_value=True)):
            self.assertIs(asyncio.run(bot.icmp_selftest_pass()), False)

    def test_everything_dead_is_inconclusive(self):
        with patch.object(bot, "ping_series", _series(False)), \
                patch.object(bot, "_anchor_tcp_ok", AsyncMock(return_value=False)):
            self.assertIsNone(asyncio.run(bot.icmp_selftest_pass()))

    def test_no_ping_method_is_inconclusive(self):
        with patch.object(bot, "ping_series", AsyncMock(side_effect=FileNotFoundError)), \
                patch.object(bot, "_anchor_tcp_ok", AsyncMock(return_value=False)):
            self.assertIsNone(asyncio.run(bot.icmp_selftest_pass()))

    def test_one_anchor_is_enough(self):
        async def fake(ip, count=2):
            return ([0.01], None) if ip == "9.9.9.9" else ([], None)
        with patch.object(bot, "ping_series", fake):
            self.assertIs(asyncio.run(bot.icmp_selftest_pass()), True)


class TestStateAndCheck(_Base):
    def test_broken_icmp_abstains_and_recovers_with_one_warning_each(self):
        target = {"type": "ping", "url": "93.184.216.34"}
        series = AsyncMock(return_value=([0.01], None))
        bot.ICMP_SELFTEST_INTERVAL, saved_interval = 0.0, bot.ICMP_SELFTEST_INTERVAL
        self.addCleanup(setattr, bot, "ICMP_SELFTEST_INTERVAL", saved_interval)

        async def scenario():
            with patch.object(bot, "ping_series", _series(False)), \
                    patch.object(bot, "_anchor_tcp_ok", AsyncMock(return_value=True)):
                first = await bot.run_single_check(target)
            with patch.object(bot, "ping_series", _series(True)):
                await bot.ensure_icmp_selftest()
                await bot._icmp_selftest_task
            return first

        with self.assertLogs(bot.logger, level="WARNING") as cm, \
                patch.object(bot, "probe_addresses", AsyncMock(return_value=["93.184.216.34"])):
            first = asyncio.run(scenario())
        self.assertEqual(first, (None, bot.PING_UNRELIABLE_MSG, None))
        self.assertTrue(bot.ping_is_reliable())
        warns = [r.getMessage() for r in cm.records if r.levelno == logging.WARNING]
        self.assertEqual(len(warns), 2)
        self.assertIn("abstains", warns[0])
        self.assertIn("again", warns[1])

    def test_inconclusive_keeps_state(self):
        bot._icmp_selftest_ok = False
        with patch.object(bot, "icmp_selftest_pass", AsyncMock(return_value=None)):
            asyncio.run(bot._run_icmp_selftest())
        self.assertIs(bot._icmp_selftest_ok, False)
        self.assertFalse(bot.ping_is_reliable())

    def test_override_abstain(self):
        os.environ["PING_RELIABLE"] = "0"
        self.assertFalse(bot.ping_is_reliable())

    def test_docker_desktop_force_skips_selftest(self):
        os.environ["PING_ON_DOCKER_DESKTOP"] = "1"
        with patch.object(bot, "icmp_selftest_pass", AsyncMock(return_value=False)) as p:
            asyncio.run(bot.ensure_icmp_selftest())
        p.assert_not_called()
        self.assertTrue(bot.ping_is_reliable())

    def test_override_skips_selftest(self):
        os.environ["PING_RELIABLE"] = "0"
        with patch.object(bot, "icmp_selftest_pass", AsyncMock(return_value=True)) as p:
            asyncio.run(bot.ensure_icmp_selftest())
        p.assert_not_called()


class TestBound(_Base):
    def test_one_pass_per_interval_for_150_targets(self):
        targets = [{"type": "ping", "url": f"93.184.{i // 250}.{i % 250 + 1}"} for i in range(150)]
        calls = []

        async def fake(ip, count=2):
            calls.append(ip)
            return [0.01], None

        async def scenario():
            with patch.object(bot, "ping_series", fake), \
                    patch.object(bot, "probe_addresses", AsyncMock(return_value=["93.184.216.34"])):
                await asyncio.gather(*(bot.run_single_check(t) for t in targets))
                await asyncio.gather(*(bot.run_single_check(t) for t in targets))

        asyncio.run(scenario())
        self.assertEqual(bot._icmp_selftest_runs, 1)
        anchor_calls = [ip for ip in calls if ip in bot.ICMP_ANCHORS]
        self.assertLessEqual(len(anchor_calls), len(bot.ICMP_ANCHORS))

    def test_next_pass_after_interval(self):
        async def scenario():
            with patch.object(bot, "icmp_selftest_pass", AsyncMock(return_value=True)):
                await bot.ensure_icmp_selftest()
                bot._icmp_selftest_at -= bot.ICMP_SELFTEST_INTERVAL + 1
                await bot.ensure_icmp_selftest()
                await bot._icmp_selftest_task
        asyncio.run(scenario())
        self.assertEqual(bot._icmp_selftest_runs, 2)


if __name__ == "__main__":
    unittest.main()
