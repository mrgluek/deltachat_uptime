"""3.3.10: TCP self-test (a stack that accepts every connect must not make TCP ports UP), the peers'
votes and the outage canary on such a node, ICMP echo identifier, WEB_HOST and ping's wait on macOS."""
import asyncio
import contextlib
import ipaddress
import json
import logging
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bot
import database
import test_metrics_idle
from test_journal_connections import CountConnections
from test_peer_seam import inline_peer_metrics

LIVE = "93.184.216.34"


class Stack:
    """Stands in for asyncio.open_connection. faked: every connect succeeds, as on a userspace network
    stack. Otherwise connects to the documentation anchors fail the way `dead` says; `down`: no network,
    every connect fails."""
    def __init__(self, faked, dead=asyncio.TimeoutError):
        self.faked, self.dead, self.down, self.calls, self.accepting = faked, dead, False, [], ()

    async def __call__(self, ip, port, **kwargs):
        self.calls.append((ip, port))
        if self.down:
            raise OSError(101, "Network is unreachable")
        if not self.faked and ip in bot.TCP_ANCHORS and ip not in self.accepting:
            raise self.dead()
        writer = MagicMock()
        writer.wait_closed = AsyncMock()
        return MagicMock(), writer

    def anchor_calls(self):
        return [ip for ip, _ in self.calls if ip in bot.TCP_ANCHORS]


def fresh_selftest(case):
    case.enterContext(patch.multiple(bot, _tcp_selftest_ok=None, _tcp_selftest_at=None, _tcp_selftest_task=None,
                                     _tcp_selftest_runs=0, _tcp_selftest_inconclusive=False))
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

    async def next_pass(self, after=None):
        bot._tcp_selftest_at -= (bot.TCP_SELFTEST_INTERVAL if after is None else after) + 1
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
        self.assertEqual(sorted(ip for ip, _ in stack.calls),
                         sorted(bot.TCP_ANCHORS + bot.ICMP_ANCHORS))  # not the target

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


class TestNoNetwork(_Base):
    """A pass while nothing is reachable proves nothing: it must not count as a healthy host."""
    async def test_first_pass_without_network_is_no_verdict_and_is_retried_soon(self):
        stack = self.stack(True)
        stack.down = True
        self.assertIs((await self.check())[0], False)        # judged as before: the connect failed
        self.assertIsNone(bot._tcp_selftest_ok)
        stack.down = False                                   # the network comes up, connects are faked
        bot._tcp_selftest_at -= bot.TCP_SELFTEST_RETRY + 1
        with self.assertLogs(bot.logger, "WARNING"):
            self.assertEqual((await self.check())[1], bot.TCP_UNRELIABLE_MSG)

    async def test_abstaining_node_keeps_abstaining_without_network(self):
        stack = self.stack(True)
        with self.assertLogs(bot.logger, "WARNING"):
            await self.check()
        stack.down = True
        await self.next_pass()
        self.assertFalse(bot.tcp_is_reliable())
        stack.down, stack.faked = False, False               # recovery needs a positive signal, and gets one
        with self.assertLogs(bot.logger, "WARNING"):
            await self.next_pass(bot.TCP_SELFTEST_RETRY)
        self.assertTrue(bot.tcp_is_reliable())

    async def test_healthy_verdict_needs_a_public_address_to_answer(self):
        stack = self.stack(False)

        async def only_timeouts(ip, port, **kwargs):
            raise asyncio.TimeoutError

        with patch.object(bot.asyncio, "open_connection", only_timeouts):
            self.assertIsNone(await bot.tcp_selftest_pass())
        self.assertIs(await bot.tcp_selftest_pass(), True)
        self.assertEqual(len(stack.calls), 6)

    async def test_retry_interval(self):
        stack = self.stack(False)
        stack.down = True
        await bot.ensure_tcp_selftest()
        await bot.ensure_tcp_selftest()                      # within the retry interval: no new pass
        self.assertEqual(bot._tcp_selftest_runs, 1)
        stack.down = False
        await self.next_pass(bot.TCP_SELFTEST_RETRY)
        self.assertEqual(bot._tcp_selftest_runs, 2)
        bot._tcp_selftest_at -= bot.TCP_SELFTEST_RETRY + 1   # a verdict now: the long interval applies
        await bot.ensure_tcp_selftest()
        await bot._tcp_selftest_task
        self.assertEqual(bot._tcp_selftest_runs, 2)


CHAT = 4210
URL = f"{LIVE}:22"


def _answer(node, status):
    return {"node_name": node, "status": status, "latency_ms": 5 if status == "up" else None,
            "error_msg": None if status == "up" else "Timeout"}


class _Quorum(_Base):
    """A node that abstains on TCP, with a TCP monitor in a quorum chat and peers."""
    def setUp(self):
        super().setUp()
        inline_peer_metrics(self)
        directory = self.enterContext(tempfile.TemporaryDirectory())
        database.close_db()
        self.enterContext(patch.object(database, "DB_PATH", str(Path(directory) / "uptime.db")))
        self.addCleanup(database.close_db)
        database.init_db()
        self.enterContext(patch.multiple(bot, dc_bot_instance=None, dc_accid=None, _vote_cache=type(bot._vote_cache)(),
                                         _alert_streaks={}, _peer_suspects={}, _lone_reporters={},
                                         _node_outliers={}, _node_unstable_until={}, _peer_flood_until={},
                                         _quorum_ctx={"at": float("-inf"), "live": [], "modes": {}, "shared": {}},
                                         _queue_degraded_notice=MagicMock()))
        database.set_local_node_name("DE")
        database.set_config("admin_chat_id", str(CHAT))
        for i, node in enumerate(["IT", "RU"]):
            database.add_or_update_peer(f"{node.lower()}@example.org", node, 200 + i)
        self.rid = database.add_resource(CHAT, URL, "Port", "tcp")
        self.set_resource(status="up", alert_state="up")
        bot._tcp_selftest_ok, bot._tcp_selftest_at = False, bot.time.monotonic()
        self.handle = self.enterContext(patch.object(bot, "handle_check_result", AsyncMock()))

    def set_resource(self, **fields):
        with database._writer_transaction() as conn:
            for key, value in fields.items():
                conn.execute(f"UPDATE resources SET {key} = ? WHERE id = ?", (value, self.rid))

    def resource(self):
        return database.get_resource_by_id(self.rid)

    def report_down(self, node="RU"):
        return bot.note_peer_reported_down(node, [{"url": URL, "status": "down", "last_checked": int(bot.time.time())}])

    async def vote(self, *statuses):
        """One check of the monitor; the peers answer with statuses. Returns the cross-check mock."""
        answers = [_answer(node, status) for node, status in zip(("IT", "RU"), statuses)]
        cross = AsyncMock(return_value=answers)
        bot._vote_cache.clear()
        with patch.object(bot, "request_peer_cross_checks_batched", cross):
            await bot.check_group_task(database.get_resources(CHAT), asyncio.Semaphore(1))
        return cross


class TestPeersDecide(_Quorum):
    async def test_reported_outage_confirmed_by_the_peers_is_down(self):
        self.assertEqual(self.report_down(), 1)
        cross = await self.vote("down", "down")
        cross.assert_awaited_once()
        r = self.resource()
        self.assertEqual((r["status"], r["alert_state"]), ("down", "down"))
        votes = {v["node"]: v["status"] for v in json.loads(r["last_votes"])}
        self.assertEqual(votes, {"DE": "unknown", "IT": "down", "RU": "down"})
        self.assertFalse(self.handle.call_args.args[1])
        self.assertIn(bot.TCP_UNRELIABLE_MSG, self.handle.call_args.args[2])

    async def test_down_monitor_recovers_by_the_peers(self):
        self.set_resource(status="down", alert_state="down")
        await self.vote("up", "up")
        self.assertEqual(self.resource()["status"], "up")
        self.assertTrue(self.handle.call_args.args[1])

    async def test_one_peer_cannot_start_an_alert_but_can_end_one(self):
        self.report_down()
        await self.vote("down")
        self.assertEqual(self.resource()["status"], "up")
        self.handle.assert_not_awaited()

        self.set_resource(status="down", alert_state="down")
        await self.vote("down")
        self.assertEqual(self.resource()["status"], "down")
        await self.vote()                                    # nobody answers: not "all nodes reach it"
        self.assertEqual(self.resource()["status"], "down")
        self.handle.assert_not_awaited()
        await self.vote("up")
        self.assertEqual(self.resource()["status"], "up")

    async def test_split_vote_is_degraded_not_down(self):
        for _ in range(bot.DEGRADED_CONFIRMATIONS):
            self.report_down()
            bot._peer_suspects[URL] = (bot.time.monotonic(), "RU", 0)
            await self.vote("up", "down")
        r = self.resource()
        self.assertEqual((r["status"], r["alert_state"]), ("up", "degraded"))

    async def test_without_a_report_or_an_alert_no_peer_is_asked(self):
        cross = await self.vote("down", "down")
        cross.assert_not_awaited()
        self.assertEqual(self.resource()["status"], "up")

    async def test_local_mode_monitor_is_left_alone(self):
        database.set_chat_alert_mode(CHAT, "local")
        bot._peer_suspects[URL] = (bot.time.monotonic(), "RU", 0)
        cross = await self.vote("down", "down")
        cross.assert_not_awaited()
        self.assertEqual(self.resource()["status"], "up")

    async def test_new_monitor_without_a_result_of_its_own_takes_reports(self):
        self.set_resource(status="unknown")
        self.assertEqual(self.report_down(), 1)
        await self.vote("down", "down")
        self.assertEqual(self.resource()["status"], "down")
        self.set_resource(status="unknown", alert_state="up")
        bot._tcp_selftest_ok = True                          # a judging node checks it itself
        self.assertEqual(self.report_down(), 0)

    async def test_grid_vote_through_the_real_batching(self):
        async def answer(peer, items, results):
            for key, _ in items:
                results[key].append(_answer(peer["node_name"], "down"))

        self.report_down()
        group = database.get_resources(CHAT)
        key = bot._cross_check_key(group[0])
        with patch.object(bot, "_batch_cross_check_peer", answer), patch.object(bot, "_peer_supports", return_value=True):
            await asyncio.wait_for(bot._run_grid_checks(
                {key: group}, {key: bot._peer_suspects[URL][2]}, asyncio.Semaphore(1), None), timeout=5)
        self.assertEqual(self.resource()["status"], "down")

    async def test_thousand_quiet_monitors_cost_no_database_or_peer_work(self):
        groups = [[{"id": i, "dc_chat_id": CHAT, "url": f"{LIVE}:{1000 + i}", "type": "tcp", "name": "",
                    "status": "up", "alert_state": "up"}] for i in range(1000)]
        cross = AsyncMock()
        with patch.object(bot, "request_peer_cross_checks_batched", cross), CountConnections() as connections:
            for group in groups:
                await bot.check_group_task(group, asyncio.Semaphore(1))
        cross.assert_not_awaited()
        self.assertEqual(connections.calls, 0)


class TestOutageCanary(_Base):
    """Where every connect succeeds, the canary needs an answer to say the host is online."""
    def setUp(self):
        super().setUp()
        self.enterContext(patch.multiple(bot, _canary_last_checked=0.0, _canary_last_result=True,
                                         _host_outage_active=False, _canary_cache_lock=asyncio.Lock()))

    def resolvers(self, faked, answering):
        sent = []

        async def open_connection(ip, port, **kwargs):
            if not faked and ip in bot.TCP_ANCHORS:
                raise asyncio.TimeoutError
            reader, writer = asyncio.StreamReader(), MagicMock(drain=AsyncMock(), wait_closed=AsyncMock())

            def write(data):
                sent.append(data)
                if answering:
                    reader.feed_data(b"\x00\x20")

            writer.write.side_effect = write
            return reader, writer

        self.enterContext(patch.object(bot.asyncio, "open_connection", open_connection))
        return sent

    async def test_faked_connects_without_an_answer_are_an_outage(self):
        sent = self.resolvers(faked=True, answering=False)
        with self.assertLogs(bot.logger, "WARNING") as logs:
            self.assertFalse(await bot.check_host_internet_connectivity(timeout=0.05, max_age=0.0))
        self.assertIn("outage", logs.output[-1])
        self.assertEqual(sent, [bot._CANARY_DNS_QUERY] * len(bot.CANARY_TARGETS))
        self.assertEqual(int.from_bytes(sent[0][:2], "big"), len(sent[0]) - 2)

    async def test_faked_connects_with_an_answer_are_online(self):
        self.resolvers(faked=True, answering=True)
        with self.assertLogs(bot.logger, "WARNING"):         # the self-test verdict
            self.assertTrue(await bot.check_host_internet_connectivity(timeout=0.5, max_age=0.0))

    async def test_healthy_host_needs_only_the_connect(self):
        sent = self.resolvers(faked=False, answering=False)
        self.enterContext(patch.object(bot, "TCP_SELFTEST_INTERVAL", 720.0))
        self.assertTrue(await bot.check_host_internet_connectivity(timeout=0.5, max_age=0.0))
        self.assertEqual(sent, [])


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
    """1,000 TCP targets, two passes each: the self-test costs 6 connects in total and no database work."""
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
        self.assertEqual(len(stack.calls), 6)

    async def test_healthy_host(self):
        stack = self.stack(False)
        results = await self.run_twice()
        self.assertEqual({r[0] for batch in results for r in batch}, {True})
        self.assertEqual(len(stack.anchor_calls()), 3)
        self.assertEqual(len(stack.calls), 2006)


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
