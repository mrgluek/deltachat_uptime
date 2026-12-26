"""3.3.10: TCP self-test (a stack that accepts every connect must not make TCP ports UP), ICMP echo
identifier, WEB_HOST and the ping binary's wait on macOS."""
import asyncio
import contextlib
import ipaddress
import logging
import os
import struct
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bot
import database
import test_metrics_idle
from test_journal_connections import CountConnections

LIVE = "93.184.216.34"


class Stack:
    """Stands in for asyncio.open_connection. faked: every connect succeeds, as on a userspace network
    stack. Otherwise connects to the documentation anchors fail the way `dead` says."""
    def __init__(self, faked, dead=asyncio.TimeoutError):
        self.faked, self.dead, self.calls, self.accepting = faked, dead, [], ()

    async def __call__(self, ip, port, **kwargs):
        self.calls.append((ip, port))
        if not self.faked and ip in bot.TCP_ANCHORS and ip not in self.accepting:
            raise self.dead()
        writer = MagicMock()
        writer.wait_closed = AsyncMock()
        return MagicMock(), writer

    def anchor_calls(self):
        return [ip for ip, _ in self.calls if ip in bot.TCP_ANCHORS]


def fresh_selftest(case):
    case.enterContext(patch.multiple(bot, _tcp_selftest_ok=None, _tcp_selftest_at=None, _tcp_selftest_task=None,
                                     _tcp_selftest_runs=0))
    case.enterContext(patch.dict(os.environ))
    os.environ.pop("TCP_RELIABLE", None)


class _Base(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        fresh_selftest(self)
        self.enterContext(patch.object(bot, "probe_addresses", AsyncMock(return_value=[LIVE])))

    def stack(self, faked, **kwargs):
        stack = Stack(faked, **kwargs)
        self.enterContext(patch.object(bot.asyncio, "open_connection", stack))
        return stack

    async def check(self, url=f"{LIVE}:22", type="tcp"):
        return await bot.run_single_check({"type": type, "url": url})

    async def next_pass(self):
        bot._tcp_selftest_at -= bot.TCP_SELFTEST_INTERVAL + 1
        await bot.ensure_tcp_selftest()
        await bot._tcp_selftest_task


class TestSelfTest(_Base):
    def test_anchors_are_the_three_documentation_ranges(self):
        nets = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
        self.assertEqual(len(bot.TCP_ANCHORS), 3)
        for ip, net in zip(bot.TCP_ANCHORS, nets):
            self.assertIn(ipaddress.ip_address(ip), ipaddress.ip_network(net))

    async def test_two_accepting_anchors_are_needed(self):
        stack = self.stack(False)
        for accepting, verdict in ((0, True), (1, None), (2, False), (3, False)):
            stack.accepting = bot.TCP_ANCHORS[:accepting]
            self.assertIs(await bot.tcp_selftest_pass(), verdict, accepting)

    async def test_faked_stack_does_not_make_a_port_up(self):
        stack = self.stack(True)
        with self.assertLogs(bot.logger, "WARNING"):
            self.assertEqual(await self.check(), (None, bot.TCP_UNRELIABLE_MSG, None))
        self.assertEqual(sorted(ip for ip, _ in stack.calls), sorted(bot.TCP_ANCHORS))  # not the target

    async def test_refused_timed_out_or_unreachable_is_a_healthy_host(self):
        for dead in (ConnectionRefusedError, asyncio.TimeoutError, OSError, PermissionError):
            fresh_selftest(self)
            self.stack(False, dead=dead)
            with self.assertNoLogs(bot.logger, "WARNING"):
                self.assertIs((await self.check())[0], True, dead)

    async def test_recovers_by_itself_with_one_warning_per_change(self):
        stack = self.stack(True)
        with self.assertLogs(bot.logger, "WARNING") as logs:
            self.assertIsNone((await self.check())[0])
            await self.next_pass()                     # still faked: no second warning
            stack.faked = False
            await self.next_pass()
            self.assertIs((await self.check())[0], True)
            await self.next_pass()
        warnings = [r.getMessage() for r in logs.records if r.levelno == logging.WARNING]
        self.assertEqual(len(warnings), 2, warnings)
        self.assertIn("abstains", warnings[0])
        self.assertIn("again", warnings[1])

    async def test_one_accepting_anchor_keeps_the_verdict(self):
        stack = self.stack(True)
        await self.check()
        stack.faked, stack.accepting = False, bot.TCP_ANCHORS[:1]
        await self.next_pass()
        self.assertFalse(bot.tcp_is_reliable())

    async def test_override(self):
        stack = self.stack(True)
        os.environ["TCP_RELIABLE"] = "0"
        self.assertEqual((await self.check())[1], bot.TCP_UNRELIABLE_MSG)
        os.environ["TCP_RELIABLE"] = "1"
        self.assertIs((await self.check())[0], True)
        self.assertEqual(stack.anchor_calls(), [])

    async def test_checks_that_need_a_reply_keep_running(self):
        bot._tcp_selftest_ok = False
        smtp = self.enterContext(patch.object(bot, "smtp_tls_handshake", AsyncMock(return_value={})))
        imaps = self.enterContext(patch.object(bot, "imaps_tls_handshake", AsyncMock(return_value={})))
        self.assertIs((await self.check(f"smtp://{LIVE}", "smtp"))[0], True)
        self.assertIs((await self.check(f"imaps://{LIVE}", "imaps"))[0], True)
        smtp.assert_awaited_once()
        imaps.assert_awaited_once()

    async def test_a_server_that_never_greets_stays_down_on_a_faked_stack(self):
        async def silent(*args, **kwargs):
            reader, writer = asyncio.StreamReader(), MagicMock()
            writer.wait_closed = AsyncMock()
            return reader, writer

        self.enterContext(patch.object(bot.asyncio, "open_connection", silent))
        self.enterContext(patch.object(bot, "HTTP_REQUEST_TIMEOUT", 0.05))
        self.assertEqual((await self.check(f"smtp://{LIVE}", "smtp"))[:2], (False, "Timeout"))


class TestWhatTheNodeReports(_Base):
    def setUp(self):
        super().setUp()
        bot._tcp_selftest_ok, bot._tcp_selftest_at = False, bot.time.monotonic()
        self.writes = []
        self.enterContext(patch.object(bot, "run_db", AsyncMock(side_effect=lambda f, *a, **k: self.writes.append((f, a)))))

    async def test_probe_target_is_stored_as_skip(self):
        rep = {"id": "probe_x", "url": f"{LIVE}:22", "type": "tcp", "name": "", "is_probe_only": True,
               "last_status": "up", "dc_chat_id": 0}
        await bot.check_group_task([rep], asyncio.Semaphore(1))
        self.assertEqual(self.writes, [(database.update_probe_target_result,
                                        (f"{LIVE}:22", "skip", None, bot.TCP_UNRELIABLE_MSG))])

    async def test_own_monitor_is_not_judged_and_asks_no_peer(self):
        rep = {"id": 1, "url": f"{LIVE}:22", "type": "tcp", "name": "", "status": "up", "dc_chat_id": 5}
        with patch.object(bot, "collect_peer_votes", AsyncMock()) as votes:
            await bot.check_group_task([rep], asyncio.Semaphore(1))
        votes.assert_not_awaited()
        self.assertEqual(self.writes, [])

    async def test_batch_answer_abstains(self):
        send = self.enterContext(patch.object(bot, "_send_peer_check_answer"))
        self.enterContext(patch.object(database, "ignored_probe_urls", return_value=set()))
        self.enterContext(patch.object(database, "get_local_node_name", return_value="N"))
        await bot._answer_batch_cross_check(MagicMock(), 1, 9, "req", [{"id": 0, "url": f"{LIVE}:22", "type": "tcp"}])
        self.assertEqual(send.call_args.args[2]["results"][0]["status"], "skip")


class TestTelemetry(unittest.IsolatedAsyncioTestCase):
    record = test_metrics_idle.TestMetricsIdle.record
    tick = test_metrics_idle.TestMetricsIdle.tick

    def setUp(self):
        test_metrics_idle.TestMetricsIdle.setUp(self)
        fresh_selftest(self)
        self.resources = [{"url": f"{LIVE}:22", "type": "tcp", "status": "up", "last_latency_ms": 1},
                          {"url": f"{LIVE}:23", "type": "tcp", "status": "paused"},
                          {"url": "https://one.example.org", "type": "http", "status": "up", "last_latency_ms": 9}]
        self.probes = []

    async def test_own_tcp_monitors_are_sent_as_skip(self):
        bot._tcp_selftest_ok = False
        await self.tick()
        metrics = {m["url"]: (m["status"], m["latency_ms"]) for m in self.sent[0][2]["metrics"]}
        self.assertEqual(metrics, {f"{LIVE}:22": ("skip", None), f"{LIVE}:23": ("paused", None),
                                   "https://one.example.org": ("up", 9)})


class TestPingCommand(_Base):
    async def test_headline_says_why_it_was_not_checked(self):
        self.stack(True)
        bot._chat_ping_anti_spam.clear()
        send = self.enterContext(patch.object(bot, "_dc_send_msg_with_stats"))
        for name, value in (("_is_dc_admin", True), ("_react", None), ("async_event_loop", None)):
            self.enterContext(patch.object(bot, name, value) if name == "async_event_loop"
                              else patch.object(bot, name, return_value=value))
        self.enterContext(patch.object(database, "get_all_peers", return_value=[]))
        self.enterContext(patch.object(database, "get_local_node_name", return_value="N"))
        event = MagicMock()
        event.payload, event.msg.chat_id = f"{LIVE}:22", 7
        with self.assertLogs(bot.logger, "WARNING"):
            bot.ping_command(MagicMock(), 1, event)
            await asyncio.gather(*(t for t in asyncio.all_tasks() if t is not asyncio.current_task()))
        text = send.call_args.args[3].text
        self.assertIn(f"Not checked**: {bot.TCP_UNRELIABLE_MSG}", text)
        self.assertNotIn("IPv6", text)


class TestScale(_Base):
    """1,000 TCP targets, two passes each: the self-test costs 3 connects in total and no database work."""
    async def run_twice(self):
        targets = [{"type": "tcp", "url": f"{LIVE}:{1000 + i}"} for i in range(1000)]
        with CountConnections() as connections:
            results = [await asyncio.gather(*(bot.run_single_check(t) for t in targets)) for _ in range(2)]
        self.assertEqual(connections.calls, 0)
        self.assertEqual(bot._tcp_selftest_runs, 1)
        return results

    async def test_faked_stack(self):
        stack = self.stack(True)
        with self.assertLogs(bot.logger, "WARNING") as logs:
            results = await self.run_twice()
        self.assertEqual(len(logs.records), 1)
        self.assertEqual({r[0] for batch in results for r in batch}, {None})
        self.assertEqual(len(stack.calls), 3)

    async def test_healthy_host(self):
        stack = self.stack(False)
        results = await self.run_twice()
        self.assertEqual({r[0] for batch in results for r in batch}, {True})
        self.assertEqual(len(stack.anchor_calls()), 3)
        self.assertEqual(len(stack.calls), 2003)


class TestEchoIdentifier(unittest.IsolatedAsyncioTestCase):
    async def test_identifier_is_random_and_never_zero(self):
        sent = []

        async def sendto(sock, packet, address):
            sent.append(packet)

        async def recvfrom(sock, size):
            reply = bytearray(sent[-1])
            reply[0] = 0  # echo reply
            return bytes(reply), None

        loop = asyncio.get_running_loop()
        with patch.object(bot.socket, "socket"), patch.object(loop, "sock_sendto", sendto), \
                patch.object(loop, "sock_recvfrom", recvfrom):
            for lowest_or_highest in (lambda n: 0, lambda n: n - 1):
                with patch.object(bot.secrets, "randbelow", lowest_or_highest):
                    await bot._dgram_ping(LIVE, 1)
        idents = [struct.unpack("!BBHHH", p[:8])[3] for p in sent]
        self.assertEqual(idents, [1, 0xFFFF])
        for packet in sent:  # the checksum covers the identifier that is sent
            self.assertEqual(bot._icmp_checksum(packet), 0)


class TestPingBinaryWait(unittest.IsolatedAsyncioTestCase):
    async def test_wait_is_milliseconds_on_macos_and_seconds_elsewhere(self):
        proc = MagicMock()
        proc.communicate = AsyncMock(return_value=(b"", b""))
        for platform, wait in (("darwin", "2000"), ("linux", "2")):
            with patch.object(bot.sys, "platform", platform), \
                    patch.object(bot.asyncio, "create_subprocess_exec", AsyncMock(return_value=proc)) as run:
                await bot._ping_binary_series(LIVE, 1)
            args = run.call_args.args
            self.assertEqual(args[args.index("-W") + 1], wait, platform)


class TestWebHost(unittest.IsolatedAsyncioTestCase):
    async def test_listen_address(self):
        for value, host in ((None, "0.0.0.0"), ("", "0.0.0.0"), ("127.0.0.1", "127.0.0.1")):
            runner, site = MagicMock(setup=AsyncMock()), MagicMock(start=AsyncMock())
            with patch.dict(os.environ), patch.object(bot.web, "AppRunner", return_value=runner), \
                    patch.object(bot.web, "TCPSite", return_value=site) as tcp_site, \
                    patch.object(bot.asyncio, "sleep", side_effect=asyncio.CancelledError):
                os.environ.pop("WEB_HOST", None)
                if value is not None:
                    os.environ["WEB_HOST"] = value
                with contextlib.suppress(asyncio.CancelledError):
                    await bot._run_web_server()
            self.assertEqual(tcp_site.call_args.args[1], host, value)


if __name__ == "__main__":
    unittest.main()
