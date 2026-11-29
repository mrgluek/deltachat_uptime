"""The watchdog ends a process that stopped making progress (2026-11-29: the scheduler loop and the
Delta Chat core calls hung for 10 hours with the web server still answering)."""
import os
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import watchdog
from watchdog import Watchdog, rpc_probe_loop


class Clock:
    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


def make(limit=900):
    clock, exits, dumps = Clock(), [], []
    wd = Watchdog(limit, exit_fn=exits.append, clock=clock, dump_fn=lambda: dumps.append(1))
    return wd, clock, exits, dumps


class WatchdogTest(unittest.TestCase):
    def test_beating_loop_is_left_alone(self):
        wd, clock, exits, _ = make()
        wd.register("scheduler")
        for _ in range(500):
            clock.t += 5
            wd.beat("scheduler")
            self.assertFalse(wd.check())
        self.assertEqual(exits, [])

    def test_silent_heartbeat_dumps_stacks_and_exits(self):
        wd, clock, exits, dumps = make()
        wd.register("scheduler")
        wd.register("rpc")
        clock.t += 899
        self.assertFalse(wd.check())
        clock.t += 2
        wd.beat("rpc")  # the core answers, the scheduler loop does not
        self.assertEqual([n for n, _ in wd.stalled()], ["scheduler"])
        self.assertTrue(wd.check())
        self.assertEqual(exits, [watchdog.EXIT_CODE])
        self.assertEqual(dumps, [1])

    def test_unregistered_name_is_not_watched(self):
        wd, clock, exits, _ = make()
        wd.register("rpc")
        wd.unregister("rpc")
        clock.t += 10_000
        self.assertFalse(wd.check())

    def test_probe_that_never_returns_ages_out(self):
        """deltachat2 waits for an answer without a timeout: a stuck core never answers."""
        wd, clock, exits, _ = make()
        wd.register("rpc")
        stuck, stop = threading.Event(), threading.Event()
        t = threading.Thread(target=rpc_probe_loop, args=(wd, stuck.wait, 0.01, "rpc", stop), daemon=True)
        t.start()
        clock.t += 901
        self.assertTrue(wd.check())
        stop.set()
        stuck.set()
        t.join(2)

    def test_probe_answers_keep_it_alive_even_with_error_answers(self):
        wd, clock, exits, _ = make()
        wd.register("rpc")
        calls = []

        def probe():
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("JSON-RPC error")  # the core answered with an error: alive
            if len(calls) >= 3:
                stop.set()

        stop = threading.Event()
        clock.t += 899
        rpc_probe_loop(wd, probe, 0.001, "rpc", stop)
        self.assertEqual(wd.stalled(), [])

    def test_env_limit(self):
        os.environ["UPTIME_WATCHDOG_SECONDS"] = "0"
        try:
            self.assertEqual(watchdog.stall_seconds_from_env(), 0.0)
            os.environ["UPTIME_WATCHDOG_SECONDS"] = "junk"
            self.assertEqual(watchdog.stall_seconds_from_env(), 900.0)
        finally:
            del os.environ["UPTIME_WATCHDOG_SECONDS"]
        self.assertEqual(watchdog.stall_seconds_from_env(), 900.0)


if __name__ == "__main__":
    unittest.main()
