"""Yggdrasil targets (200::/7): parsing, validation, and the probes hand the address on unchanged (3.3.3).

The network path itself is not tested here; every socket call is replaced."""
import asyncio
import os
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

os.environ["DB_PATH"] = "test_release_333.db"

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
import database  # noqa: E402
import globalping  # noqa: E402

YGG = "201:ffff:e518:7af1:c905:eb92:c0de:7777"


class TestYggParsing(unittest.TestCase):
    def test_parse_and_validate(self):
        cases = {
            YGG: ("ping", YGG),
            f"[{YGG}]": ("ping", YGG),
            f"[{YGG}]:443": ("tcp", f"[{YGG}]:443"),
            f"http://[{YGG}]/": ("http", f"http://[{YGG}]/"),
            f"https://[{YGG}]:8443/x": ("http", f"https://[{YGG}]:8443/x"),
            f"smtp://[{YGG}]:25": ("smtp", f"smtp://[{YGG}]"),
            f"imaps://[{YGG}]": ("imaps", f"imaps://[{YGG}]"),
            "[200::1]:22": ("tcp", "[200::1]:22"),
            "[2FF:0:0:0:0:0:0:1]:22": ("tcp", "[2ff::1]:22"),
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                kind, target = bot.parse_target(text)
                self.assertEqual((kind, target), expected)
                self.assertTrue(bot.is_safe_target_url(target, kind, resolve_dns=False))
                self.assertTrue(bot.is_safe_target_url(target, kind, resolve_dns=True))
                self.assertEqual(database.target_host(target), bot._target_host(target, kind))

    def test_host_of_each_type(self):
        for text in (f"[{YGG}]:443", f"http://[{YGG}]/", YGG):
            kind, target = bot.parse_target(text)
            self.assertEqual(bot._target_host(target, kind), YGG)
            self.assertEqual(bot._literal_ip(bot._target_host(target, kind)), YGG)

    def test_neighbouring_ranges_still_blocked(self):
        for text in ("[400::1]:22", "[fd00::1]:22", "[::1]:22", "[fe80::1]:22", "[100::1]:22"):
            kind, target = bot.parse_target(text)
            self.assertFalse(bot.is_safe_target_url(target, kind, resolve_dns=False), text)

    def test_validated_ips(self):
        self.assertEqual(bot._validated_ips(YGG, [YGG]), [YGG])

    def test_no_route_note(self):
        with patch.object(bot, "has_route_to", return_value=False), patch.object(bot, "YGG_ENABLED", True):
            self.assertIn("no IPv6 connectivity", bot._no_ipv6_note(f"[{YGG}]:443", "tcp"))
        with patch.object(bot, "has_route_to", return_value=True), patch.object(bot, "YGG_ENABLED", True):
            self.assertEqual(bot._no_ipv6_note(f"[{YGG}]:443", "tcp"), "")


class YggEnabled(unittest.IsolatedAsyncioTestCase):
    """A node with the overlay (YGG_ENABLED=1): the probes go to the address."""

    def setUp(self):
        self.enterContext(patch.object(bot, "YGG_ENABLED", True))


class TestYggProbes(YggEnabled):
    async def test_tcp_connects_to_the_address_and_port(self):
        writer = MagicMock()
        writer.wait_closed = AsyncMock()
        opened = AsyncMock(return_value=(MagicMock(), writer))
        with patch.object(bot, "has_route_to", return_value=True), patch.object(asyncio, "open_connection", opened):
            up, details, _ = await bot.run_single_check({"type": "tcp", "url": f"[{YGG}]:443"})
        self.assertTrue(up, details)
        self.assertEqual(opened.await_args.args[:2], (YGG, 443))

    async def test_tcp_without_a_route_is_skipped_not_down(self):
        with patch.object(bot, "has_route_to", return_value=False):
            up, details, _ = await bot.run_single_check({"type": "tcp", "url": f"[{YGG}]:443"})
        self.assertIsNone(up)
        self.assertEqual(details, bot.NO_IPV6_MSG)

    async def test_ping_uses_the_address(self):
        series = AsyncMock(return_value=([0.05, 0.05, 0.05], None))
        with patch.object(bot, "has_route_to", return_value=True), patch.object(bot, "ping_is_reliable", return_value=True), \
                patch.object(bot, "ping_series", series), patch.object(bot, "_load_ping_baseline", AsyncMock(return_value=False)):
            up, details, _ = await bot.run_single_check({"type": "ping", "url": YGG})
        self.assertTrue(up, details)
        self.assertEqual(series.await_args.args[0], YGG)

    async def test_http_resolver_hands_out_the_ygg_address(self):
        with patch.object(bot, "has_route_to", return_value=True):
            results = await bot.SafeResolver().resolve(YGG, 80, 0)
        self.assertEqual([(r["host"], r["port"]) for r in results], [(YGG, 80)])

    async def test_http_without_a_route_is_skipped_not_down(self):
        # aiohttp does not ask the resolver for an address written in the URL: the check does it itself
        with patch.object(bot, "has_route_to", return_value=False):
            up, details, _ = await bot.run_single_check({"type": "http", "url": f"http://[{YGG}]/"})
        self.assertIsNone(up)
        self.assertEqual(details, bot.NO_IPV6_MSG)


class TestNodeWithoutYgg(unittest.IsolatedAsyncioTestCase):
    """A node that is not set up for Yggdrasil abstains and never touches the network for such a target."""

    async def test_every_type_abstains(self):
        targets = [("ping", YGG), ("tcp", f"[{YGG}]:443"), ("http", f"http://[{YGG}]/"),
                   ("smtp", f"smtp://[{YGG}]"), ("imaps", f"imaps://[{YGG}]")]
        opened = AsyncMock(side_effect=AssertionError("connected"))
        with patch.object(bot, "YGG_ENABLED", False), patch.object(asyncio, "open_connection", opened), \
                patch.object(bot, "has_route_to", return_value=True), \
                patch.object(bot, "ping_series", AsyncMock(side_effect=AssertionError("pinged"))), \
                patch.object(bot.aiohttp.ClientSession, "_request", AsyncMock(side_effect=AssertionError("requested"))):
            for kind, url in targets:
                with self.subTest(kind=kind):
                    up, details, latency = await bot.run_single_check({"type": kind, "url": url})
                    self.assertIsNone(up)
                    self.assertEqual(details, bot.YGG_UNAVAILABLE_MSG)

    async def test_a_name_with_an_ordinary_address_is_checked(self):
        with patch.object(bot, "YGG_ENABLED", False):
            self.assertEqual(bot.pick_probe_addresses("x.test", ["203.0.113.5", YGG]), ["203.0.113.5"])
            with self.assertRaises(bot.NoYggdrasilError):
                bot.pick_probe_addresses("x.test", [YGG])

    async def test_redirect_to_a_ygg_literal_is_not_followed(self):
        with patch.object(bot, "YGG_ENABLED", False), self.assertRaises(bot.NoYggdrasilError):
            bot._guard_literal_host(f"http://[{YGG}]/", None)

    def test_add_note(self):
        with patch.object(bot, "YGG_ENABLED", False):
            self.assertIn("Yggdrasil", bot._no_ipv6_note(f"[{YGG}]:443", "tcp"))

    async def test_inbound_request_is_answered_as_not_checked(self):
        """What a node without the overlay says to a peer that asked anyway (single and batch answers use this)."""
        with patch.object(bot, "YGG_ENABLED", False):
            res = await bot.run_single_check({"id": 0, "type": "tcp", "url": f"[{YGG}]:22", "expected_keyword": None})
        self.assertEqual(bot.check_status(bot.for_peers(*res[:1], res[1])), "skip")


class TestYggPeers(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        bot._peer_caps.clear()
        self.addCleanup(bot._peer_caps.clear)
        base = [bot.PEER_CAP_BATCH_CHECK, bot.PEER_CAP_SMTP_CHECK, bot.PEER_CAP_IMAPS_CHECK]
        bot._note_peer_caps("ygg@x.org", base + [bot.PEER_CAP_YGG])
        bot._note_peer_caps("plain@x.org", base)
        bot._note_peer_caps("old@x.org", [bot.PEER_CAP_BATCH_CHECK])
        self.ygg, self.plain, self.old = {"email": "ygg@x.org"}, {"email": "plain@x.org"}, {"email": "old@x.org"}

    def test_cap_is_announced_only_with_the_flag(self):
        self.assertEqual(bot.PEER_CAP_YGG, "ygg_check")
        self.assertNotIn(bot.PEER_CAP_YGG, bot.OWN_PEER_CAPS)   # YGG_ENABLED is off by default
        env = dict(os.environ, YGG_ENABLED="1", DB_PATH="test_release_333_sub.db")
        import subprocess
        code = ("import sys; from unittest.mock import MagicMock; sys.modules['deltachat2']=MagicMock(); "
                "sys.modules['deltabot_cli']=MagicMock(); import bot; print(bot.PEER_CAP_YGG in bot.OWN_PEER_CAPS)")
        out = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True,
                             cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))).stdout.strip().splitlines()
        self.assertEqual(out[-1:], ["True"])

    def test_peer_can_check(self):
        for target in ({"type": "ping", "url": YGG}, {"type": "tcp", "url": f"[{YGG}]:443"},
                       {"type": "http", "url": f"http://[{YGG}]/"}):
            with self.subTest(target=target):
                self.assertTrue(bot._peer_can_check(self.ygg, target))
                self.assertFalse(bot._peer_can_check(self.plain, target))
                self.assertFalse(bot._peer_can_check(self.old, target))
                self.assertFalse(bot._peer_can_check({"email": "unknown@x.org"}, target))
        ordinary = {"type": "tcp", "url": "[2a00::1]:443"}
        self.assertTrue(bot._peer_can_check(self.plain, ordinary))
        self.assertTrue(bot._peer_can_check(self.old, {"type": "http", "url": "https://1.1.1.1/"}))

    def test_a_name_that_resolves_only_to_ygg(self):
        bot._dns_cache_put("ygg-only.example.net", [YGG], 300)
        bot._dns_cache_put("both.example.net", [YGG, "203.0.113.5"], 300)
        self.addCleanup(bot._dns_cache_forget, "ygg-only.example.net")
        self.addCleanup(bot._dns_cache_forget, "both.example.net")
        self.assertTrue(bot._target_needs_ygg({"url": "https://ygg-only.example.net/"}))
        self.assertFalse(bot._target_needs_ygg({"url": "both.example.net:443"}))
        self.assertFalse(bot._target_needs_ygg({"url": "never-seen.example.net"}))

    async def test_batch_goes_only_to_peers_with_ygg(self):
        sent = {}

        async def fake_batch(peer, items, results):
            sent[peer["email"]] = [t["url"] for _, t in items]

        loop = asyncio.get_running_loop()
        futures = [loop.create_future() for _ in range(3)]
        batch = [({"type": "tcp", "url": f"[{YGG}]:443"}, futures[0], None),
                 ({"type": "ping", "url": YGG}, futures[1], None),
                 ({"type": "http", "url": "https://1.1.1.1/"}, futures[2], None)]
        with patch("bot.database.get_all_peers", return_value=[self.ygg, self.plain, self.old]), \
             patch("bot._batch_cross_check_peer", side_effect=fake_batch):
            await bot._flush_cross_checks(batch)
        self.assertEqual(sorted(sent["ygg@x.org"]), sorted([f"[{YGG}]:443", YGG, "https://1.1.1.1/"]))
        self.assertEqual(sent["plain@x.org"], ["https://1.1.1.1/"])
        self.assertEqual(sent["old@x.org"], ["https://1.1.1.1/"])
        self.assertTrue(all(f.done() for f in futures))

    async def test_without_a_capable_peer_nobody_is_asked_and_the_answer_is_empty(self):
        asked = []

        async def fake_batch(peer, items, results):
            asked.append(peer["email"])

        loop = asyncio.get_running_loop()
        future = loop.create_future()
        with patch("bot.database.get_all_peers", return_value=[self.plain, self.old]), \
             patch("bot._batch_cross_check_peer", side_effect=fake_batch):
            await bot._flush_cross_checks([({"type": "ping", "url": YGG}, future, None)])
        self.assertEqual(asked, [])
        self.assertEqual(future.result(), [])   # no peer answers: the node decides alone, as with fewer than 2 voters

    async def test_capable_peer_is_asked_even_if_the_sample_would_miss_it(self):
        peers = [{"email": f"p{i}@x.org", "node_name": f"P{i}", "last_seen": 100 - i} for i in range(bot.VOTE_SAMPLE_SIZE + 3)]
        for p in peers:
            bot._note_peer_caps(p["email"], [bot.PEER_CAP_BATCH_CHECK])
        capable = dict(peers[-1])
        bot._note_peer_caps(capable["email"], [bot.PEER_CAP_BATCH_CHECK, bot.PEER_CAP_YGG])
        asked = []

        async def fake_batch(peer, items, results):
            asked.append(peer["email"])

        future = asyncio.get_running_loop().create_future()
        with patch("bot.database.get_all_peers", return_value=peers), \
             patch("bot._batch_cross_check_peer", side_effect=fake_batch):
            await bot._flush_cross_checks([({"type": "ping", "url": YGG}, future, None)])
        self.assertEqual(asked, [capable["email"]])

    async def test_single_request_skips_peers_without_ygg(self):
        sent = []
        with patch.object(bot, "dc_bot_instance", MagicMock()), patch.object(bot, "dc_accid", 1), \
             patch.object(bot, "_resolve_peer_chat_id", AsyncMock(return_value=None)), \
             patch("bot.database.is_node_target_ignored", return_value=False):
            results = await bot.request_peer_cross_checks(
                {"type": "ping", "url": YGG}, timeout=0.2, peers=[self.plain, self.old])
        self.assertEqual(results, [])
        self.assertEqual(sent, [])

    def test_metrics_of_a_ygg_target_from_a_peer_without_the_overlay_are_not_votes(self):
        metrics = [{"url": f"[{YGG}]:443", "type": "tcp", "status": "down", "last_checked": 1},
                   {"url": "https://1.1.1.1/", "type": "http", "status": "up", "last_checked": 1}]
        for who, expected in ((self.plain, ["http"]), (self.ygg, ["tcp", "http"])):
            saved = []
            peer = dict(who, node_name="n", fingerprint="fp-" + who["email"])
            payload = {"msg_id": "m1" + who["email"], "timestamp": __import__("time").time(), "metrics": metrics,
                       "caps": [bot.PEER_CAP_BATCH_CHECK]}
            with patch("bot._current_metrics_peer", side_effect=lambda p: p), \
                 patch("bot.database.save_peer_measurements_batch", side_effect=lambda n, m, *a: saved.extend(m)), \
                 patch("bot.database.save_probe_targets_batch"), \
                 patch("bot.note_peer_reported_down"), \
                 patch("bot._note_peer_announcement", side_effect=lambda p, *a, **k: p):
                bot._apply_peer_metrics(peer, payload, "mail")
            self.assertEqual([m["type"] for m in saved], expected, who["email"])

    def test_scale_needs_no_io(self):
        """A telemetry tick over 1,300 targets and 8 peers: memory only (no database, no DNS, no socket)."""
        targets = [{"type": "http", "url": f"https://host{i}.example.org/"} for i in range(1300)]
        targets += [{"type": "tcp", "url": f"[{YGG}]:{1000 + i}"} for i in range(50)]
        peers = [self.plain, self.old] * 4
        with patch("bot.database.get_peer_by_chat_id", side_effect=AssertionError("database")), \
             patch.object(bot.socket, "getaddrinfo", side_effect=AssertionError("dns")), \
             patch.object(bot, "has_route_to", side_effect=AssertionError("socket")):
            counts = [sum(1 for t in targets if bot._peer_can_check(p, t)) for p in peers]
        self.assertEqual(set(counts), {1300})


class TestYggGping(unittest.IsolatedAsyncioTestCase):
    async def test_gping_refuses_with_a_clear_reason(self):
        with self.assertRaises(globalping.GuardError) as cm:
            await globalping.ensure_public_host(YGG)
        self.assertIn("Yggdrasil", str(cm.exception))

    async def test_other_reserved_addresses_keep_the_general_message(self):
        with self.assertRaises(globalping.GuardError) as cm:
            await globalping.ensure_public_host("fd00::1")
        self.assertIn("only public addresses", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
