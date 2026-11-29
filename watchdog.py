"""Process watchdog: exit with a stack dump when the bot stops making progress.

The 2026-11-29 hang on de2: the status page kept answering, but the scheduler loop (checks, the
per-minute summary, audits) and the Delta Chat event handling stopped for 10 hours, with no error
in the log. Docker only restarts a process that exits, so nothing recovered it.

Two heartbeats are watched:
- "scheduler": the monitoring scheduler loop beats on every pass (every 5 s when healthy);
- "rpc": a small thread asks the Delta Chat core a cheap question once a minute, so a core that
  does not answer (or a dead pipe: deltachat2 waits for an answer without a timeout) is noticed.

When a heartbeat is older than `stall_seconds`, the watchdog writes the stacks of all threads to
stderr (the container log) and calls `os._exit`, and `restart: unless-stopped` starts a new process.
`kill -USR1 <pid>` (docker kill -s USR1 <container>) dumps the same stacks on demand.
"""
import faulthandler
import logging
import os
import signal
import sys
import threading
import time

logger = logging.getLogger("uptime_bot.watchdog")

EXIT_CODE = 70


class Watchdog:
    def __init__(self, stall_seconds, check_every=15.0, exit_fn=os._exit, clock=time.monotonic,
                 dump_fn=None):
        self.stall_seconds = float(stall_seconds)
        self.check_every = check_every
        self._exit = exit_fn
        self._clock = clock
        self._dump = dump_fn or self._dump_stacks
        self._beats = {}
        self._lock = threading.Lock()
        self._thread = None
        self._stop = threading.Event()

    @staticmethod
    def _dump_stacks():
        try:
            faulthandler.dump_traceback(file=sys.stderr, all_threads=True)
            sys.stderr.flush()
        except Exception:  # a dump that fails must not keep the process alive
            pass

    def register(self, name):
        """Starts watching a heartbeat; the clock starts now."""
        self.beat(name)

    def beat(self, name):
        with self._lock:
            self._beats[name] = self._clock()

    def unregister(self, name):
        with self._lock:
            self._beats.pop(name, None)

    def stalled(self):
        """[(name, seconds since its last beat)] for every heartbeat older than the limit."""
        now = self._clock()
        with self._lock:
            return sorted((name, now - at) for name, at in self._beats.items()
                          if now - at > self.stall_seconds)

    def check(self):
        """One watchdog pass. Returns True when it ended the process."""
        late = self.stalled()
        if not late:
            return False
        what = ", ".join(f"{name} silent for {int(age)} s" for name, age in late)
        logger.critical("Watchdog: no progress (%s, limit %d s). Dumping all thread stacks and "
                        "exiting so the container restarts.", what, int(self.stall_seconds))
        for handler in logging.getLogger().handlers:
            try:
                handler.flush()
            except Exception:
                pass
        self._dump()
        self._exit(EXIT_CODE)
        return True

    def start(self):
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._run, name="uptime_watchdog", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()

    def _run(self):
        while not self._stop.wait(self.check_every):
            try:
                if self.check():
                    return
            except Exception:
                logger.exception("Watchdog pass failed")


def register_usr1_dump():
    """`kill -USR1` dumps the stacks of all threads to stderr; also when the watchdog is off."""
    try:
        faulthandler.register(signal.SIGUSR1, all_threads=True, chain=False)
    except (AttributeError, ValueError, OSError, RuntimeError):
        pass  # no SIGUSR1 here (Windows) or not the main thread


def rpc_probe_loop(watchdog, probe, interval=60.0, name="rpc", stop=None):
    """Calls probe() every `interval` seconds and beats `name` after each answer.
    A probe that never returns leaves the beat to age. Runs on its own thread."""
    stop = stop or threading.Event()
    while not stop.is_set():
        try:
            probe()
            watchdog.beat(name)
        except Exception as exc:  # an error answer is an answer: the core is alive
            logger.debug("Watchdog probe: %s", exc)
            watchdog.beat(name)
        stop.wait(interval)


def stall_seconds_from_env():
    """UPTIME_WATCHDOG_SECONDS: 0 turns the watchdog off. The default (15 min) is far above
    the longest legitimate pause of the scheduler loop (the daily cleanup) and well below the
    10 hours of the 2026-11-29 hang."""
    try:
        return max(0.0, float(os.environ.get("UPTIME_WATCHDOG_SECONDS", "900")))
    except ValueError:
        return 900.0
