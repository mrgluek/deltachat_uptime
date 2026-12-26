"""3.3.12: tls://name@ip:port targets (TCP to an address, TLS handshake with a chosen server name) and
their one rule: the address, the server name and the monitor name of such a target never leave this node
towards peers, sources, other bots, third parties, the public status page or the logs."""
import asyncio
import contextlib
import datetime
import ipaddress
import json
import logging
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bot
import database
import globalping
from test_journal_connections import CountConnections
from test_peer_seam import inline_peer_metrics

SNI = "secret-name.example.org"
IP = "192.0.2.77"
IP6 = "2001:db8::77"
NAME = "Private label"
URL = f"tls://{SNI}@{IP}:443"
URL6 = f"tls://{SNI}@[{IP6}]:443"
PUBLIC_URL = "https://site.example.org"
SECRETS = ("secret-name", IP, IP6, NAME, "tls://" + SNI)
CHAT = 4312


class _Db(unittest.IsolatedAsyncioTestCase):
    """A database with two tls:// monitors and one public HTTP monitor in the admin's quorum chat, and two peers."""
    def setUp(self):
        inline_peer_metrics(self)
        directory = self.enterContext(tempfile.TemporaryDirectory())
        database.close_db()
        self.enterContext(patch.object(database, "DB_PATH", str(Path(directory) / "uptime.db")))
        self.enterContext(patch.multiple(database, _mail_kind_buffer={}, _peer_traffic_buffer={}, _peer_rtt_buffer=[]))
        self.addCleanup(database.close_db)
        database.init_db()
        self.rpc_bot = MagicMock()
        self.enterContext(patch.multiple(
            bot, dc_bot_instance=self.rpc_bot, dc_accid=1, async_event_loop=None, _vote_cache=type(bot._vote_cache)(),
            _alert_streaks={}, _peer_suspects={}, _lone_failure_backoff={}, _node_outliers={},
            _node_unstable_until={}, _peer_flood_until={}, _scheduler_cache={**bot._scheduler_cache},
            _quorum_ctx={"at": float("-inf"), "live": [], "modes": {}, "shared": {}},
            _telemetry_sent_at={}, _telemetry_delivered={}, _telemetry_last_sent={}, _telemetry_queued_status={},
            _telemetry_started_at={}, _telemetry_rt_peers={}, _telemetry_rotation_offsets={},
            _queue_degraded_notice=MagicMock(), _stale_checked_at={}))
        self.enterContext(patch.object(bot, "_get_self_addr", return_value="me@example.org"))
        self.enterContext(patch.object(bot, "_get_admin_chat_ids", side_effect=lambda b, a, ids, *args: set(ids)))
        database.set_local_node_name("DE")
        database.set_config("admin_chat_id", str(CHAT))
        for i, node in enumerate(["IT", "RU"]):
            database.add_or_update_peer(f"{node.lower()}@example.org", node, 200 + i, int(time.time()))
        self.ids = [database.add_resource(CHAT, URL, NAME, "tls", 900),
                    database.add_resource(CHAT, URL6, NAME, "tls", 900)]
        self.public = database.add_resource(CHAT, PUBLIC_URL, "Public site", "http")

    def assertNoLeak(self, value, what=""):
        text = value if isinstance(value, str) else json.dumps(value, default=repr, ensure_ascii=False)
        for secret in SECRETS:
            self.assertNotIn(secret, text, what)

    def tls_rows(self):
        return [r for r in database.get_resources(CHAT) if r["type"] == "tls"]

    def set_down(self, rid, error="Connection refused"):
        database.batch_update_resource_status([{"id": rid, "status": "up", "consecutive_failures": 0,
                                                "error_msg": None, "latency_ms": 5}])
        database.batch_update_resource_status([{"id": rid, "status": "down", "consecutive_failures": 1,
                                                "error_msg": error, "latency_ms": None}])


class TestTarget(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(bot.parse_target("tls://Example.ORG.@192.0.2.1:443"), ("tls", "tls://example.org@192.0.2.1:443"))
        self.assertEqual(bot.parse_target("TLS://example.org@[2001:0db8:0::1]:8443"),
                         ("tls", "tls://example.org@[2001:db8::1]:8443"))
        self.assertEqual(bot._tls_target_parts("tls://example.org@[2001:db8::1]:8443"), ("example.org", "2001:db8::1", 8443))
        self.assertEqual(bot._target_host("tls://example.org@192.0.2.1:443", "tls"), "192.0.2.1")
        self.assertEqual(database.target_host("tls://example.org@[2001:db8::1]:443"), "2001:db8::1")
        self.assertTrue(bot.has_tls_certificate("tls://example.org@192.0.2.1:443"))
        self.assertEqual(bot.default_check_interval("tls"), 900)
        self.assertEqual(bot.default_check_interval("tcp"), 60)

    def test_refused_forms(self):
        for bad in ("tls://", "tls://example.org", "tls://192.0.2.1:443", "tls://@192.0.2.1:443",
                    "tls://example.org@192.0.2.1", "tls://example.org@example.org:443",
                    "tls://192.0.2.1@192.0.2.1:443", "tls://[2001:db8::1]@192.0.2.1:443", "tls://123@192.0.2.1:443",
                    "tls://example.org@192.0.2.1:0", "tls://example.org@192.0.2.1:70000",
                    "tls://example.org@192.0.2.1:443/path", "tls://example.org@2001:db8::1:443",
                    "tls://example.org@[2001:db8::1%eth0]:443", "tls://example.org@192.0.2.01:443",
                    "tls://example.org@192.2.1:443", "tls://example..org@192.0.2.1:443",
                    "tls://-example.org@192.0.2.1:443", "tls://a@b@192.0.2.1:443",
                    "tls://" + "a" * 64 + ".org@192.0.2.1:443"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                bot.parse_target(bad)

    def test_other_types_parse_as_before(self):
        self.assertEqual(bot.parse_target("example.org:443"), ("tcp", "example.org:443"))
        self.assertEqual(bot.parse_target("example.org"), ("ping", "example.org"))
        self.assertEqual(bot.parse_target("https://user@example.org"), ("http", "https://user@example.org"))

    def test_the_same_addresses_are_refused_as_for_tcp(self):
        for ip in ("192.0.2.1", "198.51.100.1", "2001:db8::1", "127.0.0.1", "::1"):
            host = f"[{ip}]" if ":" in ip else ip
            with self.subTest(ip=ip):
                self.assertEqual(bot.is_safe_target_url(f"tls://example.org@{host}:443", "tls"),
                                 bot.is_safe_target_url(f"{host}:443", "tcp"))
                self.assertFalse(bot.is_safe_target_url(f"tls://example.org@{host}:443", "tls"))
        with patch.object(bot, "_is_blocked_ip", return_value=False):
            self.assertTrue(bot.is_safe_target_url("tls://example.org@192.0.2.1:443", "tls"))
            self.assertFalse(bot.is_safe_target_url("tls://example.org@192.0.2.1:443", "tcp"))  # wrong type
        net = (ipaddress.ip_network("192.0.2.0/24"),)
        with patch.object(bot, "BLOCKED_ADDRESSES", net):
            self.assertFalse(bot.is_safe_target_url("tls://example.org@192.0.2.1:443", "tls"))

    def test_redaction(self):
        for text in (URL, URL6, f"Check of {URL} failed", f"`{URL6}` (x)", URL.upper()):
            with self.subTest(text=text):
                out = bot.redact_url(text)
                for secret in ("secret-name", IP, IP6, IP6.upper()):
                    self.assertNotIn(secret, out.lower())
                self.assertIn("tls://***", out)
        self.assertEqual(bot.log_name({"url": URL, "name": NAME}), "tls monitor")
        self.assertEqual(bot.log_name({"url": PUBLIC_URL, "name": "x"}), "x")

    def test_error_texts_hold_neither_address_nor_name(self):
        cert = ssl.SSLCertVerificationError(1, "x")
        cert.verify_message = f"Hostname mismatch, certificate is not valid for '{SNI}'."
        cases = (cert, ssl.SSLError(1, f"{SNI} {IP}"), ConnectionRefusedError(61, f"Connect call failed ('{IP}', 443)"),
                 ConnectionResetError(), OSError(113, f"Connect call failed ('{IP}', 443)"),
                 OSError(f"Could not connect to {IP}:443"), ValueError(f"{SNI} {IP}"), asyncio.TimeoutError())
        for error in cases:
            with self.subTest(error=error):
                out = bot._tls_error_text(error)
                self.assertTrue(out)
                self.assertNotIn("secret-name", out)
                self.assertNotIn(IP, out)

    def test_gping_refuses_the_syntax(self):
        for payload in (URL, f"from DE {URL}", f"dns {URL}", f"trace {URL}", URL6):
            with self.subTest(payload=payload), self.assertRaises(globalping.GpingError):
                globalping.parse_gping(payload)


def _cert(tmp, name):
    cert, key = os.path.join(tmp, f"{name}.pem"), os.path.join(tmp, f"{name}.key")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "40",
                    "-subj", f"/CN={name}", "-addext", f"subjectAltName=DNS:{name}",
                    "-keyout", key, "-out", cert], check=True, capture_output=True)
    return cert, key


@unittest.skipUnless(shutil.which("openssl"), "openssl CLI needed for the test certificate")
class TestHandshake(unittest.IsolatedAsyncioTestCase):
    """A real TLS server on the loopback address; the address safety filter is switched off for it."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.cert, cls.key = _cert(cls.tmp, "example.org")
        cls.other = _cert(cls.tmp, "other.example.org")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    async def serve(self, cert=None):
        self.names, self.received = [], []
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*(cert or (self.cert, self.key)))
        ctx.sni_callback = lambda sock, name, c: self.names.append(name)
        self.done = asyncio.Event()

        async def handle(reader, writer):
            try:
                self.received.append(await reader.read())
            except (ConnectionError, ssl.SSLError):
                self.received.append(b"")
            finally:
                writer.close()
                self.done.set()

        server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=ctx)
        self.addCleanup(server.close)
        return server.sockets[0].getsockname()[1]

    def setUp(self):
        self.enterContext(patch.object(bot, "_is_blocked_ip", return_value=False))
        self.enterContext(patch.object(bot, "is_safe_target_url", return_value=True))
        self.enterContext(patch.object(bot.blockcheck, "tls_context",
                                       return_value=ssl.create_default_context(cafile=self.cert)))

    async def check(self, port, name="example.org"):
        return await bot.run_single_check({"type": "tls", "url": f"tls://{name}@127.0.0.1:{port}"})

    async def test_up_sends_the_name_as_sni_and_nothing_else_without_dns(self):
        port = await self.serve()
        no_dns = AssertionError("a tls:// check must not resolve anything")
        with patch.object(socket, "getaddrinfo", side_effect=no_dns) as getaddrinfo, \
             patch.object(bot, "_query_with_ttl", AsyncMock(side_effect=no_dns)) as query, \
             patch.object(bot.blockcheck, "diagnose_cached", AsyncMock()) as diagnose:
            is_up, details, latency = await self.check(port)
        self.assertTrue(is_up, details)
        self.assertIsInstance(latency, int)
        await asyncio.wait_for(self.done.wait(), 5)
        self.assertEqual(self.names, ["example.org"])
        self.assertEqual(self.received, [b""])            # closed after the handshake, no application data
        getaddrinfo.assert_not_called()
        query.assert_not_called()
        diagnose.assert_not_called()

    async def test_certificate_for_another_name_is_down(self):
        port = await self.serve()
        is_up, details, _ = await self.check(port, "secret-name.example.org")
        self.assertIs(is_up, False)
        self.assertEqual(details, "SSL: certificate does not match the server name")

    async def test_untrusted_certificate_is_down(self):
        port = await self.serve(self.other)
        is_up, details, _ = await self.check(port)
        self.assertIs(is_up, False)
        self.assertTrue(details.startswith("SSL: "), details)
        self.assertNotIn("127.0.0.1", details)

    async def test_refused_reset_and_timeout(self):
        server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        is_up, details, _ = await self.check(port)        # closes during the handshake
        self.assertIs(is_up, False)
        self.assertNotIn("127.0.0.1", details)
        server.close()
        await server.wait_closed()
        self.assertEqual((await self.check(port))[:2], (False, "Connection refused"))

        hold = asyncio.Event()

        async def silent(reader, writer):
            await hold.wait()
            writer.close()

        server = await asyncio.start_server(silent, "127.0.0.1", 0)
        self.addCleanup(server.close)
        self.addCleanup(hold.set)
        with patch.object(bot, "HTTP_REQUEST_TIMEOUT", 0.2):
            self.assertEqual((await self.check(server.sockets[0].getsockname()[1]))[:2], (False, "Timeout"))

    async def test_a_server_that_never_answers_the_close_is_up_at_once(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.cert, self.key)
        listener = socket.create_server(("127.0.0.1", 0))
        release = threading.Event()

        def handshake_then_silence():
            conn, _ = listener.accept()
            with ctx.wrap_socket(conn, server_side=True):
                release.wait(10)          # never reads, so never answers the close

        thread = threading.Thread(target=handshake_then_silence, daemon=True)
        thread.start()
        self.addCleanup(listener.close)
        self.addCleanup(thread.join, 5)
        self.addCleanup(release.set)
        # A check that waited for the close would outlast its own deadline
        with patch.object(bot, "HTTP_REQUEST_TIMEOUT", 2.0), patch.object(bot, "TLS_CLOSE_TIMEOUT", 5.0):
            is_up, details, latency = await self.check(listener.getsockname()[1])
        self.assertTrue(is_up, details)
        self.assertLess(latency, 1000)

    async def test_an_unanswered_close_is_dropped_later(self):
        writer = MagicMock()
        writer.wait_closed = AsyncMock(side_effect=lambda: asyncio.sleep(30))
        writer.get_extra_info.return_value.getpeercert.return_value = {"notAfter": "Jan  1 00:00:00 2030 GMT"}
        with patch.object(bot, "_open_pinned_connection", AsyncMock(return_value=writer)), \
             patch.object(bot, "HTTP_REQUEST_TIMEOUT", 0.2), patch.object(bot, "TLS_CLOSE_TIMEOUT", 0.05):
            is_up, details, latency = await self.check(443)
            self.assertTrue(is_up, details)
            self.assertLess(latency, 100)
            writer.close.assert_called_once()
            writer.transport.abort.assert_not_called()
            await asyncio.sleep(0.1)
        writer.transport.abort.assert_called_once()

    async def test_certificate_expiry(self):
        port = await self.serve()
        expires, error = await bot.check_ssl_expiry(f"tls://example.org@127.0.0.1:{port}")
        self.assertIsNone(error)
        self.assertTrue(38 < (expires - time.time()) / 86400 < 41)
        expires, error = await bot.check_ssl_expiry(f"tls://secret-name.example.org@127.0.0.1:{port}")
        self.assertIsNone(expires)
        self.assertNotIn("secret-name", error)


class TestNothingLeaves(_Db):
    def test_share_scope(self):
        rows = database.get_resources(CHAT)
        for scope in ("all", "admin", "none"):
            with self.subTest(scope=scope):
                shared = bot._filter_peer_shareable_resources(self.rpc_bot, 1, rows, scope=scope)
                self.assertEqual([r["url"] for r in shared], [] if scope == "none" else [PUBLIC_URL])

    async def test_mail_telemetry(self):
        for scope in ("all", "admin"):
            database.set_peer_share_scope(scope)
            bot._telemetry_sent_at.clear()
            with self.subTest(scope=scope), patch.object(bot, "peer_send") as send, \
                    patch.object(bot, "_resolve_peer_chat_id", AsyncMock(side_effect=lambda p: p["chat_id"])):
                await bot.broadcast_telemetry_to_peers()
                self.assertEqual(send.call_count, 2)
                for call in send.call_args_list:
                    payload = call.args[2]
                    self.assertEqual([m["url"] for m in payload["metrics"]], [PUBLIC_URL])
                    self.assertNoLeak(payload)

    async def test_realtime_telemetry(self):
        database.set_peer_share_scope("all")
        link = MagicMock()
        with patch.object(bot, "_up_peer_rt_link", return_value=(1, link)), \
             patch.object(bot, "_broadcast_peer_rt_metrics", AsyncMock(return_value=True)) as realtime:
            await bot.broadcast_telemetry_to_peers()
            await bot.broadcast_telemetry_to_peers(rt_delta=True)
        self.assertEqual(realtime.await_count, 4)
        for call in realtime.await_args_list:
            self.assertEqual([m["url"] for m in call.args[3]], [PUBLIC_URL])
            self.assertNoLeak([call.args[3], call.args[4]])

    async def test_capability_announcement(self):
        with patch.object(bot, "peer_send") as send:
            bot._announce_peer_caps(self.rpc_bot, 1)
        for call in send.call_args_list:
            self.assertNoLeak(call.args[2])

    async def test_cross_check_requests(self):
        database.set_peer_share_scope("all")
        tls = self.tls_rows()
        with CountConnections() as count:
            self.assertFalse(await bot._peer_cross_check_allowed(tls))
        self.assertEqual(count.calls, 0)
        public = database.get_resource_by_id(self.public)
        self.assertTrue(await bot._peer_cross_check_allowed([public]))          # the path itself works
        self.assertEqual(await bot._quorum_resource_ids(tls + [public]), {self.public})
        with patch.object(bot, "peer_send") as send, patch.object(bot, "_peer_supports", return_value=True), \
             patch.object(bot, "CROSS_CHECK_BATCH_WINDOW", 0), patch.object(bot, "CROSS_CHECK_BATCH_TIMEOUT", 0.01):
            for row in tls:
                self.assertEqual(await bot.request_peer_cross_checks(row, timeout=0.01), [])
                self.assertEqual(await bot.request_peer_cross_checks_batched(row), [])
                self.assertEqual(await bot.request_peer_cross_checks_batched(row, "IT", urgent=False), [])
                self.assertEqual(await bot.collect_peer_votes(row, False, fresh=True), [])
            send.assert_not_called()
            await bot.request_peer_cross_checks(public, timeout=0.01)
            self.assertEqual(send.call_count, 2)

    def test_no_grid_vote(self):
        rows = [dict(r, status="down") for r in database.get_resources(CHAT)]
        ticks = bot._due_vote_grid_ticks(rows, 10_000_000_000, 0, 0, {})
        self.assertEqual([key[1] for key in ticks], [PUBLIC_URL])

    async def test_a_failing_monitor_is_decided_here_alone(self):
        """Quorum chat, peers, sharing with everyone: retries, then DOWN at once on this node's result."""
        database.set_peer_share_scope("all")
        check = AsyncMock(return_value=(False, "Connection refused", 3))
        with patch.object(bot, "run_single_check", check), patch.object(bot, "CHECK_RETRY_GAP", 0), \
             patch.object(bot, "check_host_internet_connectivity", AsyncMock(return_value=True)) as online, \
             patch.object(bot, "check_ssl_expiry", AsyncMock(return_value=(None, "Connection refused"))), \
             patch.object(bot, "handle_check_result", AsyncMock()) as handle, \
             patch.object(bot, "peer_send") as send, \
             patch.object(bot, "request_peer_cross_checks_batched", AsyncMock()) as vote:
            await bot.check_group_task([self.tls_rows()[0]], asyncio.Semaphore(1))
        self.assertEqual(check.await_count, 1 + bot.CHECK_RETRIES)
        online.assert_awaited()
        send.assert_not_called()
        vote.assert_not_awaited()
        self.assertFalse(handle.await_args.args[1])
        row = database.get_resource_by_id(self.ids[0])
        self.assertEqual((row["status"], row["alert_state"], row["last_votes"]), ("down", "down", None))
        self.assertEqual(database.get_peer_measurements_for_url(URL), [])

    async def test_a_peer_cannot_create_or_probe_one(self):
        peer = database.get_peer("it@example.org")
        with patch.object(bot, "is_safe_target_url", return_value=True):
            metrics = [{"url": url, "type": kind, "status": "down", "last_checked": int(time.time())}
                       for url in ("tls://example.org@192.0.2.5:443", URL) for kind in ("tls", "http", "tcp")]
            metrics.append({"url": "https://mirrored.example.org", "type": "http", "status": "up"})
            bot._apply_peer_metrics(peer, {"msg_id": "m1", "metrics": metrics}, "mail")
            self.assertEqual([t["url"] for t in database.get_active_probe_targets()], ["https://mirrored.example.org"])
            self.assertEqual({m["url"] for m in database.get_all_peer_measurements()}, {"https://mirrored.example.org"})
            self.assertEqual(bot._peer_suspects, {})
            with database._writer_transaction() as conn:          # a report about one it monitors itself
                conn.execute("UPDATE resources SET status = 'up', alert_state = 'up'")
            self.assertEqual(bot.note_peer_reported_down("IT", metrics[:6]), 0)
            self.assertEqual(bot.note_peer_reported_down("IT", [{"url": PUBLIC_URL, "status": "down"}]), 1)
            self.assertEqual(list(bot._peer_suspects), [PUBLIC_URL])
            self.assertEqual(bot._parse_batch_targets([{"url": URL, "type": "tls"}, {"url": URL, "type": "http"}]),
                             [None, None])
            with patch.object(bot, "_submit_inbound_probe") as submit:
                for kind in ("tls", "tcp"):
                    bot.handle_peer_check_req(self.rpc_bot, 1, peer, 200, {"req_id": "r", "url": URL, "type": kind})
            submit.assert_not_called()

    def test_probe_target_table_refuses_them(self):
        database.save_probe_targets_batch([{"url": URL, "type": "tls"}, {"url": " TLS://a.example.org@192.0.2.1:443"},
                                           {"url": "https://ok.example.org"}], "it@example.org")
        self.assertEqual([t["url"] for t in database.get_active_probe_targets()], ["https://ok.example.org"])

    def sync_message(self):
        event = MagicMock()
        event.msg.chat_id = CHAT
        self.rpc_bot.rpc.get_basic_chat_info.return_value = {"chat_type": "Group"}
        with patch.object(bot, "_is_dc_admin", return_value=True), \
             patch.object(bot, "_dc_send_msg_with_stats") as send:
            bot.sync_command(self.rpc_bot, 1, event)
        return send.call_args.args[3].text

    def test_sync_export(self):
        text = self.sync_message()
        self.assertNoLeak(text)
        self.assertIn(PUBLIC_URL, text)
        self.assertIn("2 local-only monitor(s) are not synchronized", text)
        self.assertEqual([i["url"] for i in json.loads(bot._peer_frame(text)[1])], [PUBLIC_URL])
        database.delete_resource(CHAT, self.public)
        text = self.sync_message()                        # only local-only monitors left
        self.assertNoLeak(text)
        self.assertEqual(json.loads(bot._peer_frame(text)[1]), [])

    def test_sync_import_cannot_create_one(self):
        items = [{"url": f"tls://example.org@192.0.2.{i}:443", "type": kind, "name": "x"}
                 for i, kind in enumerate(("tls", "tcp", "http", "ping"), 1)]
        items.append({"url": "https://synced.example.org", "type": "http"})
        event = MagicMock()
        event.msg.chat_id = CHAT
        event.msg.text = f"[UPTIME_BOT_SYNC_DATA]\n{json.dumps(items)}\n[/UPTIME_BOT_SYNC_DATA]"
        with patch.object(bot, "_is_dc_admin", return_value=True), patch.object(bot, "_is_blocked_ip", return_value=False), \
             patch.object(bot, "_dc_send_msg_with_stats"):
            bot._handle_sync_data(self.rpc_bot, 1, event)
        self.assertEqual(sorted(r["url"] for r in database.get_resources(CHAT)),
                         sorted([URL, URL6, PUBLIC_URL, "https://synced.example.org"]))

    def test_sources(self):
        database.set_peer_share_scope("all")
        req = bot.sources.parse_request({
            "v": 1, "req_id": "a" * 32, "ts": int(time.time()), "answer_by": int(time.time()) + 100,
            "kind": "cmping", "hosts": [SNI], "checks": ["tcp443", "imaps993", "smtp25"]})[0]
        self.assertIsNotNone(req)
        for row in self.tls_rows():
            self.set_down(row["id"])
        answer = bot._answer_source_request(self.rpc_bot, 1, req, "DE", time.time())
        for secret in (IP, IP6, NAME, "tls://"):
            self.assertNotIn(secret, answer)
        self.assertEqual(json.loads(answer.split("\n")[1])["results"][0]["verdict"], "unknown")
        found, _ = database.get_source_monitors([URL, URL6])      # even if a request could name one
        self.assertEqual(bot._filter_peer_shareable_resources(self.rpc_bot, 1, found, scope="all"), [])

    async def test_public_status_page(self):
        token = database.get_or_create_chat_token(CHAT)
        for rid in self.ids + [self.public]:
            self.set_down(rid, "Connection refused")
        inc = database.create_incident(CHAT, int(time.time()))
        only_tls = database.create_incident(CHAT, int(time.time()))
        with database._writer_transaction() as conn:   # one incident of its own, one mixed
            conn.execute("UPDATE downtime_events SET incident_id = ?", (inc,))
            conn.execute("UPDATE downtime_events SET incident_id = ? WHERE resource_id = ?", (only_tls, self.ids[1]))
        database.start_partial_outage(self.ids[0], int(time.time()), '["IT"]')
        database.start_partial_outage(self.public, int(time.time()), '["IT"]')
        request = MagicMock()
        request.match_info = {"token": token}
        with patch.object(bot, "check_rate_limit", return_value=True), patch.object(bot, "_dashboard_cache", type(bot._dashboard_cache)()):
            page = (await bot.handle_status_page(request)).text
        self.assertNoLeak(page)
        self.assertNotIn("tls", page.split("</style>")[1].lower())
        self.assertIn("site.example.org", page)
        self.assertIn(f"Incident #{inc} ", page)
        self.assertNotIn(f"Incident #{only_tls} ", page)
        self.assertNotIn(f"ID: {self.ids[0]}", page)
        # The renderer alone filters too
        self.assertNoLeak(bot.get_dashboard_html("chat", database.get_resources(CHAT), 100.0,
                                                 database.get_recent_incidents(CHAT, 5),
                                                 partial_outages=database.get_chat_partial_outages(CHAT, 10)))

    async def public_page(self):
        request = MagicMock()
        request.match_info = {"token": database.get_or_create_chat_token(CHAT)}
        with patch.object(bot, "check_rate_limit", return_value=True), \
             patch.object(bot, "_dashboard_cache", type(bot._dashboard_cache)()), \
             patch.object(bot, "dc_bot_instance", None):
            page = (await bot.handle_status_page(request)).text
        self.assertNoLeak(page)
        return page

    def card(self, page, incident_id):
        """The text of one incident's card."""
        self.assertIn(f"Incident #{incident_id} ", page)
        return page.split(f"Incident #{incident_id} ")[1].split('class="monitor-card"')[0]

    def events_of(self, rid):
        with database._writer_transaction() as conn:
            return conn.execute("SELECT COUNT(*) FROM downtime_events WHERE resource_id = ?", (rid,)).fetchone()[0]

    async def test_no_removal_path_brings_an_incident_back(self):
        by_id, by_url = self.ids
        by_reply = database.add_resource(CHAT, f"tls://{SNI}@192.0.2.78:443", NAME + " 3", "tls", 900)
        stale = database.add_resource(CHAT, f"tls://{SNI}@192.0.2.79:443", NAME + " 4", "tls", 900)
        removed = (by_id, by_url, by_reply, stale)
        for rid in removed:
            self.set_down(rid)
        incident = database.get_recent_incidents(CHAT, 1)[0]["id"]
        self.assertNotIn(f"Incident #{incident} ", await self.public_page())

        event = MagicMock()
        event.msg.chat_id = CHAT
        event.msg.quote = None
        with patch.object(bot, "_is_dc_admin", return_value=True), patch.object(bot, "_dc_send_msg_with_stats"), \
             patch.object(bot, "trigger_chat_incident_sync"):
            for payload in (str(by_id), URL6):
                event.payload = payload
                bot.remove_command(self.rpc_bot, 1, event)
            event.payload = ""
            event.msg.quote = {"text": f"Target: tls://{SNI}@192.0.2.78:443"}
            bot.remove_command(self.rpc_bot, 1, event)
        with database._writer_transaction() as conn:
            conn.execute("UPDATE resources SET created_at = 1, stale_warning_level = 14, stale_warning_at = 1 "
                         "WHERE id = ?", (stale,))
        with patch.object(bot, "_is_stale_for", return_value=True), patch.object(bot, "_send_stale_message", AsyncMock()), \
             patch.object(bot, "sync_chat_incident_state", AsyncMock()):
            await bot.check_stale_downtime_notifications({"id": stale}, int(time.time()))

        for rid in removed:
            self.assertIsNone(database.get_resource_by_id(rid))
            self.assertEqual(self.events_of(rid), 0)
        page = await self.public_page()
        self.assertNotIn(f"Incident #{incident} ", page)
        self.assertNotIn("Resource #", page)
        self.assertEqual(database.get_recent_incidents(CHAT, 5, public_only=True), [])
        await bot.sync_chat_incident_state(CHAT)          # the chat's incident still ends
        self.assertEqual(database.get_incident_by_id(CHAT, incident)["status"], "resolved")

    def test_removing_a_public_monitor_or_the_chat_is_as_before(self):
        self.set_down(self.public)
        self.set_down(self.ids[0])
        self.assertTrue(database.delete_resource(CHAT, self.public))
        self.assertEqual(self.events_of(self.public), 1)          # public history stays
        self.assertFalse(database.delete_resource(CHAT + 1, self.ids[0]))
        self.assertEqual(self.events_of(self.ids[0]), 1)          # nothing removed, nothing deleted
        database.delete_chat_data(CHAT)
        self.assertEqual(self.events_of(self.ids[0]), 0)

    async def test_a_shared_incident_follows_its_public_monitor(self):
        self.set_down(self.ids[0])
        self.set_down(self.public)
        incident = database.get_recent_incidents(CHAT, 1)[0]["id"]
        hour = int(time.time()) - 7200
        with database._writer_transaction() as conn:          # the tls:// one failed first and is still down
            conn.execute("UPDATE incidents SET started_at = ?", (hour,))
            conn.execute("UPDATE downtime_events SET went_down_at = ? WHERE resource_id = ?", (hour, self.ids[0]))
            conn.execute("UPDATE downtime_events SET went_down_at = ? WHERE resource_id = ?", (hour + 3600, self.public))
        stamp = lambda ts: datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
        card = self.card(await self.public_page(), incident)
        self.assertIn("Ongoing", card)
        self.assertIn(f"Started: {stamp(hour + 3600)} UTC", card)
        self.assertNotIn(stamp(hour), card)
        with database._writer_transaction() as conn:
            conn.execute("UPDATE downtime_events SET went_up_at = ? WHERE resource_id = ?", (hour + 3900, self.public))
        self.assertEqual(database.get_incident_by_id(CHAT, incident)["status"], "ongoing")
        for removed in (False, True):
            if removed:
                database.delete_resource(CHAT, self.ids[0])
            with self.subTest(removed=removed):
                card = self.card(await self.public_page(), incident)
                self.assertIn("Resolved", card)
                self.assertNotIn("Ongoing", card)
                self.assertIn(f"{stamp(hour + 3600)} \u2192 {stamp(hour + 3900)} UTC (5m 0s)", card)

    async def test_limits_count_public_rows_only(self):
        now = int(time.time())
        with database._writer_transaction() as conn:
            def incident(rid):
                inc = conn.execute("INSERT INTO incidents (dc_chat_id, status, started_at, resolved_at) "
                                   "VALUES (?, 'resolved', ?, ?)", (CHAT, now - 100, now - 50)).lastrowid
                conn.execute("INSERT INTO downtime_events (resource_id, went_down_at, went_up_at, incident_id) "
                             "VALUES (?, ?, ?, ?)", (rid, now - 100, now - 50, inc))
                return inc

            public = [incident(self.public) for _ in range(5)]
            for _ in range(7):
                incident(self.ids[0])                     # newer than every public one
            for i in range(10):
                conn.execute("INSERT INTO partial_outages (resource_id, started_at, ended_at, nodes_down) "
                             "VALUES (?, ?, ?, '[\"IT\"]')", (self.public, now - 1000 + i, now - 900))
            for i in range(12):
                conn.execute("INSERT INTO partial_outages (resource_id, started_at, ended_at, nodes_down) "
                             "VALUES (?, ?, ?, '[\"IT\"]')", (self.ids[0], now - 500 + i, now - 400))
        page = await self.public_page()
        for inc in public:
            self.assertIn(f"Incident #{inc} ", page)
        self.assertEqual(page.count("unreachable from IT"), 10)
        # The chat's own views are not filtered
        self.assertNotIn(public[0], [i["id"] for i in database.get_recent_incidents(CHAT, 5)])
        self.assertEqual({p["url"] for p in database.get_chat_partial_outages(CHAT, 10)}, {URL})

    def test_the_chats_own_status_app_shows_it(self):
        state = bot.build_status_state(CHAT, chat_name="chat")
        shown = {m["url"]: m["name"] for m in state["monitors"]}
        self.assertEqual(shown[URL], NAME)
        self.assertEqual(shown[URL6], NAME)

    async def test_logs(self):
        records = []
        handler = logging.Handler(logging.DEBUG)
        handler.emit = lambda record: records.append(record.getMessage())
        root = logging.getLogger()
        root.addHandler(handler)
        self.addCleanup(root.removeHandler, handler)
        self.addCleanup(bot.logger.setLevel, bot.logger.level)
        bot.logger.setLevel(logging.DEBUG)
        rows = self.tls_rows()
        with patch.object(bot, "CHECK_RETRY_GAP", 0), patch.object(bot, "is_safe_target_url", return_value=True), \
             patch.object(bot, "_is_blocked_ip", return_value=False), \
             patch.object(bot, "_open_pinned_connection",
                          AsyncMock(side_effect=OSError(113, f"Connect call failed ('{IP}', 443)"))), \
             patch.object(bot, "handle_check_result", AsyncMock()):
            online = AsyncMock(return_value=False)        # host outage
            with patch.object(bot, "check_host_internet_connectivity", online):
                await bot.check_group_task([rows[0]], asyncio.Semaphore(1))
            online.return_value = True
            await bot.check_group_task([rows[0]], asyncio.Semaphore(1))       # retries, DOWN, expiry check
            bot._open_pinned_connection.side_effect = bot.NoIPv6Error(bot.NO_IPV6_MSG)
            await bot.check_group_task([rows[1]], asyncio.Semaphore(1))       # skipped: no IPv6 here
        bot.log_check_summary(0)
        for days in (14, 30):
            database.update_stale_warning_level(self.ids[0], 14 if days == 30 else 0)
            with patch.object(bot, "_is_stale_for", return_value=True), patch.object(bot, "_stale_checked_at", {}), \
                 patch.object(bot, "_send_stale_message", AsyncMock()), patch.object(bot, "sync_chat_incident_state", AsyncMock()):
                with database._writer_transaction() as conn:
                    conn.execute("UPDATE resources SET created_at = 1, stale_warning_at = 1 WHERE id = ?", (self.ids[0],))
                await bot.check_stale_downtime_notifications({"id": self.ids[0]}, int(time.time()))
        text = "\n".join(records)
        for expected in ("Retry", "Host internet outage", "Check result", "SSL check for tls://***", "Check skipped", "Auto-removing"):
            self.assertIn(expected, text)
        self.assertNoLeak(text)


class TestSchedule(_Db):
    async def test_a_new_monitor_is_checked_within_a_minute_then_every_15(self):
        """The first slot of a 900 s interval could be 15 minutes away."""
        with database._writer_transaction() as conn:
            conn.execute("UPDATE resources SET id = 50 WHERE url = ?", (URL,))  # its slot: 550 s into the interval
        start = 1_800_000_000
        now = [start]
        dispatched = []
        sleep = asyncio.sleep

        async def check(group, *args, **kwargs):
            for r in group:
                if r["url"] == URL:
                    dispatched.append(now[0] - start)
                    database.record_check_results([{"id": r["id"], "status": "up", "consecutive_failures": 0,
                                                    "error_msg": None, "latency_ms": 1}], None)
                    with database._writer_transaction() as conn:
                        conn.execute("UPDATE resources SET last_checked = ? WHERE id = ?", (now[0], r["id"]))
                bot.running_resource_ids.discard(r["id"])

        async def advance(_):
            for _ in range(20):
                await sleep(0)
            if now[0] >= start + 1900:
                raise asyncio.CancelledError
            now[0] += 5

        async def run_db(fn, *args):
            return fn(*args)

        clock = MagicMock(time=lambda: now[0], monotonic=lambda: now[0] - start)
        with patch.multiple(bot, time=clock, run_db=run_db, dc_bot_instance=None, _host_outage_active=False,
                            _scheduler_cache={"resources": None, "resources_ts": 0, "probe_targets": [],
                                              "probe_targets_ts": start, "ttl": 0},
                            _check_finished_at={}, running_resource_ids=set(), run_and_track_group=check,
                            _check_report_notices=AsyncMock(), push_status_apps=AsyncMock(),
                            realtime_status_tick=AsyncMock(), _broadcast_peer_updates=AsyncMock(),
                            audit_abandoned_chats=AsyncMock(), last_peer_telemetry_broadcast=start), \
                patch.object(database, "get_active_probe_targets", return_value=[]), \
                patch.object(database, "audit_peers_offline", return_value=[]), \
                patch.object(asyncio, "sleep", advance), self.assertRaises(asyncio.CancelledError), \
                self.assertNoLogs(bot.logger, "ERROR"):
            await bot.monitoring_scheduler_loop()
        self.assertEqual(len(dispatched), 3, dispatched)
        self.assertLess(dispatched[0], 60)
        for earlier, later in zip(dispatched, dispatched[1:]):
            self.assertTrue(900 <= later - earlier <= 920, dispatched)


class TestCommands(_Db):
    def command(self, handler, payload, bot_=None):
        event = MagicMock()
        event.msg.chat_id = CHAT
        event.msg.quote = None
        event.payload = payload
        with patch.object(bot, "_is_dc_admin", return_value=True), patch.object(bot, "_react"), \
             patch.object(bot, "_is_blocked_ip", return_value=False), \
             patch.object(bot, "_monitor_sender", return_value=("admin@example.org", True)), \
             patch.object(bot, "_dc_send_msg_with_stats") as send:
            handler(self.rpc_bot, 1, event)
        return send.call_args.args[3].text

    def test_add_list_status_pause_resume_remove(self):
        reply = self.command(bot.add_command, "tls://Secret-Name.example.org@192.0.2.9:8443 Nine")
        self.assertIn("tls://secret-name.example.org@192.0.2.9:8443", reply)
        self.assertIn("Checking every 15 min", reply)
        row = database.get_resources(CHAT)[-1]
        self.assertEqual((row["type"], row["interval"], row["name"]), ("tls", 900, "Nine"))
        self.assertIn("already being monitored",
                      self.command(bot.add_command, "tls://secret-name.example.org@192.0.2.9:8443"))
        self.assertIn(row["url"], self.command(bot.list_command, ""))
        self.assertIn("Total Monitors: `4`", self.command(bot.status_command, ""))
        self.assertIn("Maintenance Mode Enabled", self.command(bot.pause_command, f"{row['url']} 2h"))
        self.assertGreater(database.get_resource_by_id(row["id"])["maintenance_until"], time.time() + 7000)
        self.assertIn("Resumed", self.command(bot.resume_command, row["url"]))
        self.assertIn("Removed monitor", self.command(bot.remove_command, row["url"]))
        self.assertIsNone(database.get_resource_by_id(row["id"]))
        self.assertIn("Checking once a minute", self.command(bot.add_command, "example.org:25"))

    def test_add_refuses_what_tcp_refuses(self):
        event = MagicMock()
        event.msg.chat_id = CHAT
        for target in ("tls://example.org@192.0.2.9:443", "tls://example.org@127.0.0.1:443"):
            event.payload = target
            with patch.object(bot, "_is_dc_admin", return_value=True), \
                 patch.object(bot, "_dc_send_msg_with_stats") as send:
                bot.add_command(self.rpc_bot, 1, event)
            self.assertIn("Cannot check internal", send.call_args.args[3].text)

    def test_alertmode_says_who_decides(self):
        reply = self.command(bot.alertmode_command, "")
        self.assertIn("2 `tls://` monitor(s) are always decided by this node alone", reply)
        self.assertNotIn("not shared with peers", reply)

    async def test_ping_asks_no_peer(self):
        database.set_peer_share_scope("all")
        event = MagicMock()
        event.msg.chat_id = CHAT
        event.payload = URL
        sent = asyncio.Event()
        with patch.object(bot, "_is_dc_admin", return_value=True), patch.object(bot, "_react"), \
             patch.object(bot, "_is_blocked_ip", return_value=False), \
             patch.object(bot, "async_event_loop", None), \
             patch.object(bot, "run_single_check", AsyncMock(return_value=(True, "5 ms", 5))), \
             patch.object(bot, "check_ssl_expiry", AsyncMock(return_value=(None, "Timeout"))), \
             patch.object(bot, "request_peer_cross_checks", AsyncMock(return_value=[])) as cross, \
             patch.object(bot, "peer_send") as send, \
             patch.object(bot, "_dc_send_msg_with_stats", side_effect=lambda *a, **k: sent.set()) as reply:
            bot.ping_command(self.rpc_bot, 1, event)
            await asyncio.wait_for(sent.wait(), 5)
        cross.assert_not_called()
        send.assert_not_called()
        text = reply.call_args.args[3].text
        self.assertIn(URL, text)
        self.assertIn("this node only", text)
        self.assertNotIn("Multi-Region", text)


class TestLoad(_Db):
    """1,000 tls:// monitors: they add no peer traffic, no core call and no database read per monitor."""
    def setUp(self):
        super().setUp()
        with database._writer_transaction() as conn:
            conn.executemany(
                "INSERT INTO resources (dc_chat_id, url, name, type, interval, status, last_changed, alert_state) "
                "VALUES (?, ?, ?, 'tls', 900, 'up', 0, 'up')",
                [(CHAT, f"tls://{SNI}@192.0.2.1:{1000 + i}", f"{NAME} {i}") for i in range(1000)])
        database.set_peer_share_scope("all")

    async def test_telemetry_pass(self):
        with patch.object(bot, "peer_send") as send, CountConnections() as count:
            await bot.broadcast_telemetry_to_peers()
        self.assertLessEqual(count.calls, 20)
        self.assertEqual(self.rpc_bot.rpc.method_calls, [])
        for call in send.call_args_list:
            self.assertEqual(len(call.args[2]["metrics"]), 1)
            self.assertNoLeak(call.args[2])

    async def test_check_pass(self):
        rows = [r for r in database.get_all_resources() if r["type"] == "tls"]
        for r in rows:
            r["ssl_last_checked"] = int(time.time())
        handshake = AsyncMock(return_value={})
        limit = asyncio.Semaphore(bot.CHECK_CONCURRENCY)
        with patch.object(bot, "tls_sni_handshake", handshake), patch.object(bot, "is_safe_target_url", return_value=True), \
             patch.object(bot, "_prewarm_target_dns", AsyncMock(return_value=True)), \
             patch.object(bot, "peer_send") as send, CountConnections() as count:
            await asyncio.gather(*(bot.check_group_task([r], limit) for r in rows))
        self.assertEqual(handshake.await_count, len(rows))
        send.assert_not_called()
        self.assertLessEqual(count.calls, 10)
        self.assertEqual(self.rpc_bot.rpc.method_calls, [])

    def test_quorum_and_status_views(self):
        rows = database.get_resources(CHAT)
        with CountConnections() as count:
            self.assertEqual(bot._quorum_resource_ids_sync(rows), {self.public})
            self.assertEqual(bot._due_vote_grid_ticks([dict(r, status="up") for r in rows], 0, 0, 0, {}), {})
        self.assertLessEqual(count.calls, 8)
        with CountConnections() as count:
            bot.build_status_state(CHAT, chat_name="c")
        self.assertLessEqual(count.calls, 12)
        with CountConnections() as count:
            page = bot.get_dashboard_html("c", rows, 100.0)
        self.assertNoLeak(page)
        self.assertLessEqual(count.calls, 5)


if __name__ == "__main__":
    unittest.main()
