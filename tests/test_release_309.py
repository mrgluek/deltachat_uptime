"""3.0.9: the watchdog also sees a single stuck RPC call that slowly exhausts rpc_executor while the
core still answers the probe (audit heartbeat), a core that hangs during startup, and the settings
reach the container."""
import asyncio
import os
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import bot
import watchdog
from watchdog import Watchdog

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Clock:
    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


def make(limit=900):
    clock, exits, dumps = Clock(), [], []
    wd = Watchdog(limit, exit_fn=exits.append, clock=clock, dump_fn=lambda: dumps.append(1))
    return wd, clock, exits, dumps


class AuditHeartbeat(unittest.TestCase):
    def run_passes(self, wd, clock, pass_fn, count, timeout=0.02):
        """Runs `count` audit attempts the way the scheduler does (one every 30 s)."""
        async def go():
            runner = bot._AuditRunner()
            for _ in range(count):
                clock.t += 30
                runner.start()
                if runner.task is not None:
                    await asyncio.wait([runner.task], timeout=1)
                runner.skip_until = 0.0  # no real waiting in the test
        with mock.patch.object(bot, "process_watchdog", wd), \
             mock.patch.object(bot, "incident_audit_pass", pass_fn), \
             mock.patch.object(bot, "AUDIT_TIMEOUT_SECONDS", timeout):
            asyncio.run(go())

    def test_stuck_rpc_with_live_probe_is_caught(self):
        """One RPC call never returns; the scheduler and the probe keep beating, as with a core
        that still answers get_all_account_ids. Each attempt would pin one rpc_executor worker."""
        wd, clock, exits, _ = make()
        with mock.patch.object(bot.threading, "Thread"):
            bot.start_watchdog(mock.Mock(), wd)

        async def stuck_pass():
            await asyncio.Event().wait()  # an RPC future that never completes

        for _ in range(60):  # up to 30 min
            self.run_passes(wd, clock, stuck_pass, 1)
            wd.beat("scheduler")
            wd.beat("rpc")
            wd.beat("outbox")
            if wd.check():
                break
        self.assertEqual(exits, [watchdog.EXIT_CODE])
        self.assertEqual([n for n, _ in wd.stalled()], ["audit"])
        self.assertLess(clock.t - 100.0, 1200)

    def test_finished_pass_beats_and_timeout_does_not(self):
        wd, clock, exits, _ = make()
        wd.register("audit")
        clock.t += 800

        async def ok_pass():
            return None
        self.run_passes(wd, clock, ok_pass, 1)
        self.assertEqual(wd.stalled(), [])
        self.assertEqual(wd._beats["audit"], clock.t)

        wd2, clock2, _, _ = make()
        wd2.register("audit")

        async def slow_pass():
            await asyncio.sleep(10)
        self.run_passes(wd2, clock2, slow_pass, 3)  # timeouts: no beat
        self.assertEqual(wd2._beats["audit"], 100.0)

    def test_incident_sync_runs_before_the_rpc_steps(self):
        order = []

        async def notices():
            order.append("notices")

        async def push():
            order.append("push")

        async def tick():
            order.append("tick")

        async def run_db(fn, *a):
            order.append("incidents")
            return []
        with mock.patch.object(bot, "_check_report_notices", notices), \
             mock.patch.object(bot, "push_status_apps", push), \
             mock.patch.object(bot, "realtime_status_tick", tick), \
             mock.patch.object(bot, "run_db", run_db):
            asyncio.run(bot.incident_audit_pass())
        self.assertEqual(order, ["notices", "incidents", "push", "tick"])


class StartupHang(unittest.TestCase):
    def test_probe_is_watched_from_on_init_and_a_hung_core_is_caught(self):
        wd, clock, exits, _ = make()
        release = threading.Event()
        fake_bot = mock.Mock()
        fake_bot.rpc.get_all_account_ids.side_effect = lambda: release.wait(5)  # core never answers
        bot.start_watchdog(fake_bot, wd)
        self.assertEqual(sorted(wd._beats), ["audit", "outbox", "rpc", "scheduler"])
        clock.t += 901
        self.assertTrue(wd.check())
        self.assertEqual([n for n, _ in wd.stalled()], ["audit", "outbox", "rpc", "scheduler"])
        wd.stop()
        release.set()

    def test_disabled_watchdog_starts_nothing(self):
        wd, _, _, _ = make(limit=0)
        with mock.patch.object(bot.threading, "Thread") as thread:
            self.assertFalse(bot.start_watchdog(mock.Mock(), wd))
        thread.assert_not_called()
        self.assertEqual(wd._beats, {})

    def test_on_init_starts_it_before_the_first_core_call_of_startup(self):
        calls = []

        class Stop(Exception):
            pass

        def core(*a):
            calls.append("core")
            raise Stop()

        args = mock.Mock()

        def _serve_cmd():
            pass
        args.cmd = _serve_cmd
        with mock.patch.object(bot, "setup_custom_command_parser"), \
             mock.patch.object(bot, "start_watchdog", lambda b: calls.append("watchdog")), \
             mock.patch.object(bot, "ensure_configured_account", core):
            with self.assertRaises(Stop):
                bot.on_init(mock.Mock(), args)
        self.assertEqual(calls, ["watchdog", "core"])

    def test_usr1_dump_is_registered_even_when_the_watchdog_is_off(self):
        wd, _, _, _ = make(limit=0)
        with mock.patch.object(watchdog, "register_usr1_dump") as reg:
            bot.start_watchdog(mock.Mock(), wd)
        reg.assert_called_once()


class Settings(unittest.TestCase):
    def test_compose_passes_both_variables_with_defaults(self):
        text = open(os.path.join(ROOT, "docker-compose.yml")).read()
        self.assertIn("- UPTIME_WATCHDOG_SECONDS=${UPTIME_WATCHDOG_SECONDS:-900}", text)
        self.assertIn("- UPTIME_AUDIT_TIMEOUT_SECONDS=${UPTIME_AUDIT_TIMEOUT_SECONDS:-120}", text)

    def test_audit_timeout_env(self):
        key = "UPTIME_AUDIT_TIMEOUT_SECONDS"
        try:
            for raw, want in (("45", 45.0), ("0", 0.0), ("junk", 120.0), ("", 120.0), ("-5", 120.0)):
                os.environ[key] = raw
                self.assertEqual(bot.audit_timeout_from_env(), want, raw)
            del os.environ[key]
            self.assertEqual(bot.audit_timeout_from_env(), 120.0)
        finally:
            os.environ.pop(key, None)

    def test_version_has_a_changelog_section(self):
        self.assertIn("## [3.0.9]", open(os.path.join(ROOT, "CHANGELOG.md")).read())


if __name__ == "__main__":
    unittest.main()
