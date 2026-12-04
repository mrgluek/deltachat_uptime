"""imaps:// monitors: target parsing, the greeting dialogue against a local fake TLS server, certificate
expiry, and the peer capability (an older peer neither gets nor votes on an imaps target)."""
import asyncio
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

TEST_DB = "test_imaps_check.db"
os.environ["DB_PATH"] = TEST_DB

try:
    import deltachat2  # noqa: F401
except ImportError:
    sys.modules['deltachat2'] = MagicMock()
try:
    import deltabot_cli  # noqa: F401
except ImportError:
    class MockBotCli:
        def __init__(self, *args, **kwargs):
            pass
        def on(self, *args, **kwargs):
            return lambda func: func
        def on_init(self, func):
            return func
        def on_start(self, func):
            return func
    sys.modules['deltabot_cli'] = MagicMock(BotCli=MockBotCli)

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import bot  # noqa: E402

HOST = "mail.test"


class TestImapsTarget(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(bot.parse_target("imaps://chatmail.uk"), ("imaps", "imaps://chatmail.uk"))
        self.assertEqual(bot.parse_target("IMAPS://Mail.Example.org"), ("imaps", "imaps://mail.example.org"))
        self.assertEqual(bot.parse_target("imaps://chatmail.uk:993"), ("imaps", "imaps://chatmail.uk"))  # default dropped
        self.assertEqual(bot.parse_target("imaps://chatmail.uk:1993"), ("imaps", "imaps://chatmail.uk:1993"))
        self.assertEqual(bot.parse_target("imaps://[2a00:da00::1]:993"), ("imaps", "imaps://[2a00:da00::1]"))

    def test_parse_invalid(self):
        for bad in ("imaps://", "imaps://host/path", "imaps://user@host", "imaps://host:abc",
                    "imaps://host:70000", "imaps://[not-ipv6]", "imaps://bad_host!"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                bot.parse_target(bad)

    def test_host_port_and_safety(self):
        self.assertEqual(bot._imaps_host_port("imaps://chatmail.uk"), ("chatmail.uk", 993))
        self.assertEqual(bot._imaps_host_port("imaps://[2a00::1]:1993"), ("2a00::1", 1993))
        self.assertEqual(bot._target_host("imaps://chatmail.uk:1993", "imaps"), "chatmail.uk")
        self.assertTrue(bot.is_safe_target_url("imaps://1.1.1.1", "imaps"))
        self.assertFalse(bot.is_safe_target_url("imaps://127.0.0.1", "imaps"))
        self.assertFalse(bot.is_safe_target_url("imaps://10.0.0.5:993", "imaps"))
        self.assertFalse(bot.is_safe_target_url("imaps://localhost", "imaps"))

    def test_certificate_tracking_and_ignore_patterns(self):
        self.assertTrue(bot.has_tls_certificate("imaps://chatmail.uk"))
        self.assertTrue(bot.database.target_matches_ignore("imaps://dnd.wb.ru", ["*:993"]))
        self.assertFalse(bot.database.target_matches_ignore("imaps://dnd.wb.ru:1993", ["*:993"]))

    def test_peer_batch_accepts_imaps(self):
        targets = bot._parse_batch_targets([{"url": "imaps://1.1.1.1", "type": "imaps"},
                                            {"url": "imaps://127.0.0.1", "type": "imaps"}])
        self.assertEqual(targets[0]["type"], "imaps")
        self.assertIsNone(targets[1])


def _make_cert(tmp: str, name: str, days: int = 2) -> tuple[str, str]:
    cert, key = os.path.join(tmp, f"{name}.pem"), os.path.join(tmp, f"{name}.key")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", str(days),
                    "-subj", f"/CN={name}", "-addext", f"subjectAltName=DNS:{name}",
                    "-keyout", key, "-out", cert], check=True, capture_output=True)
    return cert, key


@unittest.skipUnless(shutil.which("openssl"), "openssl CLI needed for the test certificate")
class TestImapsHandshake(unittest.IsolatedAsyncioTestCase):
    """A real asyncio TLS server on 127.0.0.1 that speaks enough IMAP."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.cert, cls.key = _make_cert(cls.tmp, HOST, days=40)
        cls.other_cert, cls.other_key = _make_cert(cls.tmp, "other.test")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    async def asyncSetUp(self):
        self.commands = []
        self.greeting = b"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n"
        self.answer_capability = True
        self.greeting_delay = 0
        self.closed = asyncio.Event()
        self.server_cert = (self.cert, self.key)
        self.server_names = []
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0, ssl=self._server_ctx())
        self.port = self.server.sockets[0].getsockname()[1]
        trusting = ssl.create_default_context(cafile=self.cert)
        self.patches = [
            patch("bot.probe_addresses", AsyncMock(return_value=["127.0.0.1"])),
            patch("bot.ssl.create_default_context", return_value=trusting),
        ]
        for p in self.patches:
            p.start()

    async def asyncTearDown(self):
        for p in self.patches:
            p.stop()
        self.server.close()
        await self.server.wait_closed()

    def _server_ctx(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*self.server_cert)
        ctx.sni_callback = lambda sock, name, c: self.server_names.append(name)
        return ctx

    async def _handle(self, reader, writer):
        try:
            if self.greeting_delay:
                await asyncio.sleep(self.greeting_delay)
            writer.write(self.greeting)
            await writer.drain()
            if not self.greeting.startswith(b"* OK") and not self.greeting.startswith(b"* PREAUTH"):
                return
            while True:
                line = await reader.readline()
                if not line:
                    return
                tag, _, cmd = line.decode().strip().partition(" ")
                self.commands.append(cmd.upper())
                if cmd.upper() == "CAPABILITY" and self.answer_capability:
                    writer.write(b"* CAPABILITY IMAP4rev1 STARTTLS\r\n" + tag.encode() + b" OK done\r\n")
                elif cmd.upper() == "LOGOUT":
                    writer.write(b"* BYE bye\r\n" + tag.encode() + b" OK logged out\r\n")
                    await writer.drain()
                    return
                await writer.drain()
        except (ConnectionError, ssl.SSLError):
            pass
        finally:
            writer.close()
            self.closed.set()

    def url(self):
        return f"imaps://{HOST}:{self.port}"

    async def test_greeting_ok_sends_sni_capability_and_logout(self):
        cert = await asyncio.wait_for(bot.imaps_tls_handshake(self.url()), 10)
        self.assertIn("notAfter", cert)
        self.assertEqual(self.commands, ["CAPABILITY", "LOGOUT"])
        self.assertEqual(self.server_names, [HOST])  # SNI is the target name

    async def test_preauth_is_a_greeting(self):
        self.greeting = b"* PREAUTH ready\r\n"
        await asyncio.wait_for(bot.imaps_tls_handshake(self.url()), 10)

    async def test_capability_is_optional(self):
        self.answer_capability = False
        cert = await asyncio.wait_for(bot.imaps_tls_handshake(self.url()), 15)
        self.assertIn("notAfter", cert)

    async def test_bad_greetings(self):
        for greeting in (b"* BYE server shutting down\r\n", b"* NO try later\r\n", b"SSH-2.0-OpenSSH\r\n", b"220 smtp\r\n"):
            self.greeting = greeting
            with self.subTest(greeting=greeting), self.assertRaisesRegex(bot.IMAPCheckError, "IMAP: greeting"):
                await asyncio.wait_for(bot.imaps_tls_handshake(self.url()), 10)

    async def test_wrong_hostname_certificate(self):
        self.server.close()
        await self.server.wait_closed()
        self.server_cert = (self.other_cert, self.other_key)
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", self.port, ssl=self._server_ctx())
        with self.assertRaises(ssl.SSLError) as cm:
            await asyncio.wait_for(bot.imaps_tls_handshake(self.url()), 10)
        self.assertTrue(bot._short_ssl_error(cm.exception).startswith("SSL: "))

    async def test_certificate_expiry_tracking(self):
        exp_ts, err = await bot.check_ssl_expiry(self.url())
        self.assertIsNone(err)
        days = (exp_ts - __import__("time").time()) / 86400
        self.assertTrue(38 < days < 41, days)

    async def test_run_single_check_imaps(self):
        resource = {"id": 0, "url": self.url(), "type": "imaps"}
        with patch("bot._prewarm_target_dns", AsyncMock(return_value=True)), \
             patch("bot.is_safe_target_url", return_value=True):
            is_up, details, latency = await bot.run_single_check(resource)
            self.assertTrue(is_up, details)
            self.assertIsInstance(latency, int)

            self.greeting = b"* BYE no\r\n"
            is_up, details, _ = await bot.run_single_check(resource)
            self.assertFalse(is_up)
            self.assertTrue(details.startswith("IMAP: greeting"), details)

    async def test_oversized_line(self):
        self.greeting = b"* OK " + b"A" * 6000 + b"\r\n"
        with self.assertRaisesRegex(bot.IMAPCheckError, "line too long"):
            await asyncio.wait_for(bot.imaps_tls_handshake(self.url()), 10)

    async def test_server_closes_before_the_greeting(self):
        self.greeting = b""
        with self.assertRaisesRegex(bot.IMAPCheckError, "connection closed"):
            await asyncio.wait_for(bot.imaps_tls_handshake(self.url()), 10)

    async def test_slow_greeting_reaches_the_timeout(self):
        self.greeting_delay = 5
        resource = {"id": 0, "url": self.url(), "type": "imaps"}
        with patch("bot._prewarm_target_dns", AsyncMock(return_value=True)), \
             patch("bot.is_safe_target_url", return_value=True), patch("bot.HTTP_REQUEST_TIMEOUT", 0.7), \
             patch("bot.blockcheck.diagnose_cached", AsyncMock(return_value=None)):
            is_up, details, _ = await bot.run_single_check(resource)
        self.assertFalse(is_up)
        self.assertEqual(details, "Timeout")

    async def test_socket_is_closed_on_error_paths(self):
        for greeting in (b"* BYE no\r\n", b"* OK " + b"A" * 6000 + b"\r\n"):
            self.greeting = greeting
            self.closed.clear()
            with self.assertRaises(bot.IMAPCheckError):
                await asyncio.wait_for(bot.imaps_tls_handshake(self.url()), 10)
            await asyncio.wait_for(self.closed.wait(), 5)   # the server saw the connection end
        # and on the timeout path: the transport is aborted, not left to a TLS close handshake
        self.greeting, self.greeting_delay = b"* OK\r\n", 5
        self.closed.clear()
        with self.assertRaises(asyncio.TimeoutError):
            await asyncio.wait_for(bot.imaps_tls_handshake(self.url()), 0.5)
        await asyncio.wait_for(self.closed.wait(), 6)

    async def test_silent_capability_does_not_cost_latency_or_the_result(self):
        self.answer_capability = False   # the server never answers CAPABILITY
        resource = {"id": 0, "url": self.url(), "type": "imaps"}
        with patch("bot._prewarm_target_dns", AsyncMock(return_value=True)), \
             patch("bot.is_safe_target_url", return_value=True):
            is_up, details, latency = await bot.run_single_check(resource)
        self.assertTrue(is_up, details)
        self.assertLess(latency, 1500)       # the 3 s wait for CAPABILITY is not in it
        self.assertEqual(details, f"{latency} ms")

    async def test_goodbye_is_capped_by_the_deadline(self):
        self.answer_capability = False
        marks = {}
        began = __import__("time").monotonic()
        cert = await asyncio.wait_for(
            bot.imaps_tls_handshake(self.url(), deadline=began + 1.0, marks=marks), 10)
        self.assertIn("notAfter", cert)
        self.assertLess(__import__("time").monotonic() - began, 1.5)   # not 3 s
        self.assertIn("ready", marks)

    async def test_goodbye_that_hits_the_outer_timeout_stays_up(self):
        self.answer_capability = False
        resource = {"id": 0, "url": self.url(), "type": "imaps"}
        real = bot.imaps_tls_handshake

        async def no_cap(url, family=None, *, deadline=None, marks=None):
            return await real(url, family, deadline=None, marks=marks)   # a handshake that ignores the cap

        with patch("bot._prewarm_target_dns", AsyncMock(return_value=True)), \
             patch("bot.is_safe_target_url", return_value=True), patch("bot.HTTP_REQUEST_TIMEOUT", 1.5), \
             patch("bot.imaps_tls_handshake", no_cap):
            is_up, details, latency = await bot.run_single_check(resource)
        self.assertTrue(is_up, details)
        self.assertLess(latency, 1000)

    async def test_check_adds_no_database_or_config_access(self):
        """The check runs on the existing timer per target: nothing in it reads the database or the config."""
        resource = {"id": 0, "url": self.url(), "type": "imaps"}
        with patch("bot._prewarm_target_dns", AsyncMock(return_value=True)), \
             patch("bot.is_safe_target_url", return_value=True), \
             patch("bot.database._connect", side_effect=AssertionError("database connection")) as connect, \
             patch("bot.database.get_config", side_effect=AssertionError("config read")) as get_config:
            is_up, details, _ = await bot.run_single_check(resource)
        self.assertTrue(is_up, details)
        connect.assert_not_called()
        get_config.assert_not_called()


class TestImapsBlockHint(unittest.IsolatedAsyncioTestCase):
    async def test_sni_diagnosis_for_imaps(self):
        seen = {}

        async def fake(host, port, use_tls, ips):
            seen.update(host=host, port=port, tls=use_tls)
            return bot.blockcheck.TAG_SNI

        resource = {"type": "imaps", "url": "imaps://mail.example.org:1993"}
        with patch("bot.probe_addresses", AsyncMock(return_value=["93.184.216.34"])), \
             patch("bot.blockcheck.diagnose_cached", fake):
            _, error, _ = await bot._annotate_block(resource, (False, "Timeout", 5000))
        self.assertEqual(error, "SNI block? Timeout")
        self.assertEqual(seen, {"host": "mail.example.org", "port": 1993, "tls": True})

    async def test_server_that_answered_is_not_diagnosed(self):
        resource = {"type": "imaps", "url": "imaps://mail.example.org"}
        with patch("bot.blockcheck.diagnose_cached", AsyncMock(side_effect=AssertionError("diagnosed"))):
            result = await bot._annotate_block(resource, (False, "IMAP: greeting '* BYE'", 50))
        self.assertEqual(result[1], "IMAP: greeting '* BYE'")


class TestImapsPeers(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        bot._peer_caps.clear()
        bot._note_peer_caps("new@x.org", [bot.PEER_CAP_BATCH_CHECK, bot.PEER_CAP_SMTP_CHECK, bot.PEER_CAP_IMAPS_CHECK])
        bot._note_peer_caps("smtp@x.org", [bot.PEER_CAP_BATCH_CHECK, bot.PEER_CAP_SMTP_CHECK])  # 3.1.x
        bot._note_peer_caps("old@x.org", [bot.PEER_CAP_BATCH_CHECK])
        self.new, self.smtp, self.old = {"email": "new@x.org"}, {"email": "smtp@x.org"}, {"email": "old@x.org"}

    def tearDown(self):
        bot._peer_caps.clear()

    def test_own_caps_announce_imaps(self):
        self.assertIn(bot.PEER_CAP_IMAPS_CHECK, bot.OWN_PEER_CAPS)
        self.assertEqual(bot.PEER_CAP_IMAPS_CHECK, "imaps_check")

    def test_peer_can_check(self):
        target = {"type": "imaps", "url": "imaps://1.1.1.1"}
        self.assertTrue(bot._peer_can_check(self.new, target))
        self.assertFalse(bot._peer_can_check(self.smtp, target))
        self.assertFalse(bot._peer_can_check(self.old, target))
        self.assertFalse(bot._peer_can_check({"email": "unknown@x.org"}, target))
        # other types are unchanged
        self.assertTrue(bot._peer_can_check(self.smtp, {"type": "smtp", "url": "smtp://1.1.1.1"}))
        self.assertTrue(bot._peer_can_check(self.old, {"type": "http", "url": "https://1.1.1.1"}))

    async def test_batch_skips_older_peers_for_imaps(self):
        sent = {}

        async def fake_batch(peer, items, results):
            sent[peer["email"]] = [t["type"] for _, t in items]

        loop = asyncio.get_running_loop()
        fut_imaps, fut_http = loop.create_future(), loop.create_future()
        batch = [({"type": "imaps", "url": "imaps://1.1.1.1"}, fut_imaps, None),
                 ({"type": "http", "url": "https://1.1.1.1"}, fut_http, None)]
        with patch("bot.database.get_all_peers", return_value=[self.new, self.smtp, self.old]), \
             patch("bot._batch_cross_check_peer", side_effect=fake_batch):
            await bot._flush_cross_checks(batch)
        self.assertEqual(sorted(sent["new@x.org"]), ["http", "imaps"])
        self.assertEqual(sent["smtp@x.org"], ["http"])
        self.assertEqual(sent["old@x.org"], ["http"])
        self.assertTrue(fut_imaps.done() and fut_http.done())

    def test_metrics_of_imaps_from_older_peer_are_not_votes(self):
        saved = []
        metrics = [{"url": "imaps://1.1.1.1", "type": "imaps", "status": "down", "last_checked": 1},
                   {"url": "https://1.1.1.1", "type": "http", "status": "up", "last_checked": 1}]
        for peer in (self.old, self.new):
            saved.clear()
            peer = dict(peer, node_name="n", fingerprint="fp-" + peer["email"])
            payload = {"msg_id": "m1" + peer["email"], "timestamp": __import__("time").time(),
                       "metrics": metrics, "caps": bot.OWN_PEER_CAPS if peer["email"] == "new@x.org" else [bot.PEER_CAP_BATCH_CHECK]}
            with patch("bot._current_metrics_peer", side_effect=lambda p: p), \
                 patch("bot.database.save_peer_measurements_batch", side_effect=lambda n, m, *a: saved.extend(m)), \
                 patch("bot.database.save_probe_targets_batch"), \
                 patch("bot.note_peer_reported_down"), \
                 patch("bot._note_peer_announcement", side_effect=lambda p, *a, **k: p):
                bot._apply_peer_metrics(peer, payload, "mail")
            types = [m["type"] for m in saved]
            if peer["email"] == "old@x.org":
                self.assertEqual(types, ["http"])
            else:
                self.assertEqual(types, ["imaps", "http"])


class TestImapsTelemetry(unittest.IsolatedAsyncioTestCase):
    """The monitors a node shares with its peers: an imaps target goes only to peers that announce the cap."""

    def setUp(self):
        import database
        import json
        from pathlib import Path
        from outbox import Outbox
        from test_peer_seam import inline_peer_metrics
        inline_peer_metrics(self)
        directory = self.enterContext(tempfile.TemporaryDirectory())
        database.close_db()
        self.enterContext(patch.object(database, "DB_PATH", str(Path(directory) / "uptime.db")))
        self.enterContext(patch.multiple(database, _mail_kind_buffer={}, _peer_traffic_buffer={}, _peer_rtt_buffer=[]))
        database.init_db()
        self.addCleanup(database.close_db)
        self.database, self.json = database, json
        self.now = 2_000_000
        self.enterContext(patch.object(bot.time, "time", side_effect=lambda: self.now))
        self.client = MagicMock()
        self.sent = []
        self.client.rpc.send_msg.side_effect = lambda accid, chat, message: self.sent.append(
            (chat, json.loads(message.text.splitlines()[1]))) or len(self.sent)
        self.peers = [{"email": "new@x.org", "node_name": "New", "chat_id": 10},
                      {"email": "old@x.org", "node_name": "Old", "chat_id": 11}]
        self.resources = [{"url": "https://one.example.org", "type": "http", "status": "up"},
                          {"url": "imaps://mail.example.org", "type": "imaps", "status": "up"}]
        self.box = Outbox(clock=lambda: self.now, burst=100)
        clock = lambda: self.now
        self.enterContext(patch.multiple(
            bot, dc_bot_instance=self.client, dc_accid=1, dc_outbox=self.box, monotonic=clock,
            _telemetry_sent_at={}, _telemetry_last_sent={}, _telemetry_started_at={}, _telemetry_delivered={},
            _telemetry_queued_status={}, _telemetry_rotation_offsets={}, _peer_desired_interval={}, _local_degraded={},
            _peer_telemetry_interval={}, _processed_msg_ids=set(),
            _resolve_peer_chat_id=AsyncMock(side_effect=lambda peer: peer["chat_id"]),
            _filter_peer_shareable_resources=lambda *args: args[-1],
            _get_self_addr=lambda *args: "local@example.org"))
        bot._peer_caps.clear()
        self.addCleanup(bot._peer_caps.clear)
        bot._note_peer_caps("new@x.org", bot.OWN_PEER_CAPS)
        bot._note_peer_caps("old@x.org", [bot.PEER_CAP_BATCH_CHECK, bot.PEER_CAP_SMTP_CHECK])

    async def test_imaps_monitor_is_not_sent_to_an_older_peer(self):
        with patch.multiple(self.database, get_all_peers=lambda: self.peers,
                            get_all_resources=lambda: self.resources, get_active_probe_targets=lambda: []):
            await bot.broadcast_telemetry_to_peers()
        urls = {chat: [m["url"] for m in payload["metrics"]] for chat, payload in self.sent}
        self.assertEqual(urls.get(10), ["https://one.example.org", "imaps://mail.example.org"])
        self.assertEqual(urls.get(11), ["https://one.example.org"])


def tearDownModule():
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(TEST_DB + suffix):
            os.remove(TEST_DB + suffix)


if __name__ == "__main__":
    unittest.main()
