"""3.3.9: wide hidden message trim, one shared TLS context, ICMP datagram socket first."""
import asyncio
import os
import sqlite3
import ssl
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

import blockcheck
import bot
import database
from test_audit4_fixes import AuditCase

NOW = 2_000_000
DAY = 86400
OLD = NOW - 3 * DAY
_REAL_CONNECT = sqlite3.connect
BIG = '0=1\nE={"updates":[{"payload":{"pad":"' + "x" * 2000 + '"}}]}'
COLUMNS = ("id", "chat_id", "from_id", "type", "hidden", "state", "timestamp", "timestamp_rcvd",
           "download_state", "param")


def row(msg_id, **changes):
    """An old, delivered hidden service message of the bot itself."""
    values = dict(id=msg_id, chat_id=12, from_id=1, type=10, hidden=1, state=26, timestamp=OLD,
                  timestamp_rcvd=0, download_state=0, param="0=1")
    values.update(changes)
    return tuple(values[c] for c in COLUMNS)


def incoming(msg_id, **changes):
    return row(msg_id, **{"from_id": 40, "state": 16, "timestamp_rcvd": OLD, **changes})


# Each of these must survive the wide rule.
KEPT = [
    row(900001, chat_id=3), row(900002, chat_id=9), row(900003, from_id=2), row(900004, from_id=5),
    row(900005, type=80), row(900006, state=18), row(900007, state=19), row(900008, state=20),
    row(900009),                                   # still in the send queue
    incoming(900010, download_state=10), incoming(900011, download_state=1000),
    row(900012, timestamp=NOW - 3600),             # young
    incoming(900013, timestamp_rcvd=NOW - 3600),   # sent long ago, received an hour ago
    row(900014, hidden=0), incoming(900015, hidden=0),
]
KEPT_IDS = {r[0] for r in KEPT}


class FakeRpc:
    def __init__(self, path):
        self.path = path
        self.calls = []
        self.info_calls = 0

    def get_info(self, accid):
        self.info_calls += 1
        return {"database_dir": self.path}

    def delete_messages(self, accid, ids):
        self.calls.append(list(ids))
        conn = _REAL_CONNECT(self.path)
        conn.executemany("DELETE FROM msgs WHERE id = ?", [(i,) for i in ids])
        conn.commit()
        conn.close()

    @property
    def deleted(self):
        return [i for call in self.calls for i in call]


class WideTrimCase(AuditCase):
    OWN = 12400        # own hidden messages: ids 1..OWN, the first LARGE of them are large carriers
    LARGE = 100
    INCOMING = 1700    # incoming hidden messages: ids 20001..
    VISIBLE = 1000

    def setUp(self):
        super().setUp()
        self.core = os.path.join(self.tmp.name, "dc.db")
        self.make_core(self.core)
        self.rpc = FakeRpc(self.core)
        self.bot = MagicMock()
        self.bot.rpc = self.rpc
        self.stack.enter_context(patch.object(bot, "_storage_config_dir", None))
        self.opens, self.statements = [], []

        def connect(target, *args, **kwargs):
            conn = _REAL_CONNECT(target, *args, **kwargs)
            if "dc.db" in str(target) and "mode=ro" in str(target):
                self.opens.append(str(target))
                conn.set_trace_callback(self.statements.append)
            return conn
        self.stack.enter_context(patch.object(bot.sqlite3, "connect", side_effect=connect))
        for key in ("hidden_trimmed", "hidden_bytes", "hidden_wide_trimmed"):
            bot._bot_stats[key] = 0
        bot._bot_stats["hidden_candidates"] = bot._bot_stats["hidden_wide_candidates"] = None
        bot._hidden_trim_warned.clear()

    def make_core(self, path, queue="smtp2"):
        conn = _REAL_CONNECT(path)
        conn.execute("CREATE TABLE msgs (id INTEGER PRIMARY KEY, chat_id INTEGER, from_id INTEGER, type INTEGER, "
                     "hidden INTEGER, state INTEGER, timestamp INTEGER, timestamp_rcvd INTEGER, "
                     "download_state INTEGER, param TEXT)")
        rows = [row(i, param=BIG if i <= self.LARGE else "0=1") for i in range(1, self.OWN + 1)]
        rows += [incoming(20000 + i) for i in range(1, self.INCOMING + 1)]
        rows += [row(40000 + i, hidden=0) for i in range(self.VISIBLE)]
        conn.executemany(f"INSERT INTO msgs VALUES ({','.join('?' * len(COLUMNS))})", rows + KEPT)
        if queue:
            conn.execute(f"CREATE TABLE {queue} (id INTEGER PRIMARY KEY, msg_id INTEGER NOT NULL)")
            conn.execute(f"INSERT INTO {queue} (msg_id) VALUES (900009)")
        conn.commit()
        conn.close()

    def remaining(self):
        conn = _REAL_CONNECT(self.core)
        try:
            return {r[0] for r in conn.execute("SELECT id FROM msgs")}
        finally:
            conn.close()

    def set_modes(self, narrow=None, wide=None):
        if narrow:
            database.set_config("hidden_trim", narrow)
        if wide:
            database.set_config("hidden_trim_wide", wide)

    def run_pass(self):
        return bot.trim_hidden_status_updates(self.bot, 1, NOW)

    def bot_db_opens(self):
        with patch.object(database, "_connect", side_effect=database._connect) as connect:
            self.run_pass()
        return connect.call_count


class TestWideTrim(WideTrimCase):
    def test_default_is_dry_and_counts_both_rules(self):
        self.assertEqual(bot.get_hidden_trim_wide_mode(), "dry")
        with self.assertLogs(bot.logger, level="INFO") as logs:
            self.assertEqual(self.run_pass(), 0)
        self.assertEqual(self.rpc.calls, [])
        text = "\n".join(logs.output)
        total = self.OWN + self.INCOMING
        self.assertIn(f"would delete {total} hidden service messages older than a day "
                      f"({self.OWN} own, {self.INCOMING} incoming; {self.LARGE} of them are large", text)
        self.assertIn(f"would delete {self.LARGE} hidden status update messages", text)
        self.assertEqual(bot._bot_stats["hidden_wide_candidates"], total)
        self.assertEqual(len(self.opens), 1)

    def test_upgrade_with_cleanup_on_deletes_no_more_than_before(self):
        self.set_modes(narrow="on")
        self.run_pass()
        self.assertEqual(self.rpc.deleted, list(range(1, self.LARGE + 1)))
        self.run_pass()
        self.assertEqual(len(self.rpc.deleted), self.LARGE)

    def test_wide_on_is_bounded_per_pass(self):
        self.set_modes(wide="on")
        self.assertEqual(self.run_pass(), bot.HIDDEN_TRIM_MAX)
        self.assertEqual(self.rpc.deleted, list(range(1, bot.HIDDEN_TRIM_MAX + 1)))
        self.assertLessEqual(len(self.rpc.calls), 10)
        self.assertTrue(all(len(c) <= bot.PEER_CHAT_TRIM_CHUNK for c in self.rpc.calls))
        self.assertEqual((len(self.opens), self.rpc.info_calls), (1, 1))
        # one query over the message table, one for the send queue's name
        self.assertEqual(sum("FROM msgs" in s for s in self.statements), 1, self.statements[:5])
        self.assertLessEqual(len(self.statements), 3)

    def test_bot_database_opens_do_not_grow_with_rows(self):
        # a dry pass: the two modes, the three lists of referenced ids (path and counts come from the core)
        self.assertLessEqual(self.bot_db_opens(), 8)
        self.set_modes(wide="on")
        # the same, plus one peer channel id check per chunk of 50 deletions (10 a pass at most)
        self.assertLessEqual(self.bot_db_opens(), 18)

    def test_backlog_clears_and_everything_else_stays(self):
        self.set_modes(wide="on")
        total = self.OWN + self.INCOMING
        passes = -(-total // bot.HIDDEN_TRIM_MAX)
        self.assertEqual(sum(self.run_pass() for _ in range(passes)), total)
        self.assertEqual(self.run_pass(), 0)
        self.assertEqual(self.remaining(), KEPT_IDS | set(range(40000, 40000 + self.VISIBLE)))

    def test_referenced_ids_are_never_deleted(self):
        self.set_modes(wide="on")
        with patch.object(database, "get_retained_message_ids", return_value={1, 2}), \
                patch.object(database, "get_peer_rt_message_ids", return_value={3, 20001}), \
                patch.object(database, "get_retire_message_ids", return_value={4}):
            self.run_pass()
        self.assertEqual(self.rpc.deleted[0], 5)
        self.assertFalse({1, 2, 3, 4, 20001} & set(self.rpc.deleted))

    def test_off_stops_both_rules(self):
        self.set_modes(narrow="off", wide="on")
        self.assertEqual(bot.get_hidden_trim_wide_mode(), "off")
        self.assertEqual(self.run_pass(), 0)
        self.assertEqual((self.opens, self.rpc.calls), ([], []))

    def test_wide_off_leaves_only_the_narrow_rule(self):
        self.set_modes(wide="off")
        self.run_pass()
        self.assertFalse(any("COUNT(*)" in s for s in self.statements))
        self.assertIsNone(bot._bot_stats["hidden_wide_candidates"])
        self.assertEqual(bot._bot_stats["hidden_candidates"], self.LARGE)

    def test_older_core_send_queue(self):
        os.remove(self.core)
        self.make_core(self.core, queue="smtp")
        self.set_modes(wide="on")
        self.run_pass()
        self.assertEqual(len(self.rpc.deleted), bot.HIDDEN_TRIM_MAX)
        self.assertIn(900009, self.remaining())

    def test_without_a_send_queue_the_wide_rule_deletes_nothing(self):
        os.remove(self.core)
        self.make_core(self.core, queue=None)
        self.set_modes(narrow="on", wide="on")
        with self.assertLogs(bot.logger, level="WARNING") as logs:
            self.run_pass()
            self.run_pass()
        self.assertEqual(len(logs.records), 1)
        self.assertEqual(self.rpc.deleted, list(range(1, self.LARGE + 1)))  # the narrow rule still runs

    def test_command(self):
        sent = []
        event = MagicMock()
        event.msg.from_id = 7
        with patch.object(bot, "_is_dc_admin", return_value=True), \
                patch.object(bot, "_dc_send_msg_with_stats", side_effect=lambda b, a, c, m, **k: sent.append(m.text)), \
                patch.object(bot, "_command_allowed", return_value=True, create=True):
            for payload in ("", "wide on", "wide", "wide maybe", "off", "wide dry"):
                event.payload = payload
                bot.hiddentrim_command(self.bot, 1, event)
        self.assertIn("older than a day: `dry`", sent[0])
        self.assertIn("set to `on`", sent[1])
        self.assertIn("older than a day: `on`", sent[2])
        self.assertIn("Usage", sent[3])
        self.assertIn("does not run", sent[5])
        self.assertEqual((database.get_config("hidden_trim"), database.get_config("hidden_trim_wide")),
                         ("off", "dry"))


class TestDryReply(WideTrimCase):
    OWN = INCOMING = VISIBLE = LARGE = 1

    def replies(self, *payloads):
        sent = []
        event = MagicMock()
        event.msg.from_id = 7
        with patch.object(bot, "_is_dc_admin", return_value=True), \
                patch.object(bot, "_dc_send_msg_with_stats", side_effect=lambda b, a, c, m, **k: sent.append(m.text)), \
                patch.object(bot, "_command_allowed", return_value=True, create=True):
            for payload in payloads:
                event.payload = payload
                bot.hiddentrim_command(self.bot, 1, event)
        return sent

    def test_dry_says_the_wide_rule_still_deletes(self):
        reply = self.replies("wide on", "dry")[1]
        self.assertIn("set to `dry`", reply)
        self.assertIn("wide rule is still `on`", reply)
        self.assertIn("`/hiddentrim wide off`", reply)
        self.assertIn("`/hiddentrim wide dry`", reply)

    def test_no_warning_when_the_wide_rule_does_not_delete(self):
        sent = self.replies("dry", "wide off", "dry", "wide on", "on", "off")
        for reply in (sent[0], sent[2], sent[4], sent[5]):
            self.assertNotIn("still", reply)


class TestSharedTlsContext(unittest.TestCase):
    def setUp(self):
        saved = dict(blockcheck._tls_contexts)
        blockcheck._tls_contexts.clear()
        self.addCleanup(lambda: (blockcheck._tls_contexts.clear(), blockcheck._tls_contexts.update(saved)))

    def test_one_context_per_kind_rebuilt_daily(self):
        clock = [1000.0]
        with patch.object(blockcheck.ssl, "create_default_context", side_effect=ssl.create_default_context) as make, \
                patch.object(blockcheck.time, "monotonic", side_effect=lambda: clock[0]):
            first = blockcheck.tls_context()
            self.assertIs(blockcheck.tls_context(), first)
            unchecked = blockcheck.tls_context(verify=False)
            self.assertIs(blockcheck.tls_context(verify=False), unchecked)
            self.assertEqual(make.call_count, 2)
            clock[0] += blockcheck.TLS_CONTEXT_TTL
            self.assertIsNot(blockcheck.tls_context(), first)
        self.assertEqual((first.check_hostname, first.verify_mode), (True, ssl.CERT_REQUIRED))
        self.assertEqual((unchecked.check_hostname, unchecked.verify_mode), (False, ssl.CERT_NONE))

    def test_a_context_without_ca_certificates_is_not_kept(self):
        empty = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.assertEqual(empty.cert_store_stats()["x509_ca"], 0)
        good = ssl.create_default_context()
        with patch.object(blockcheck.ssl, "create_default_context", side_effect=[empty, good]) as make:
            self.assertIs(blockcheck.tls_context(), empty)   # used once, as before
            self.assertIs(blockcheck.tls_context(), good)    # built again
            self.assertIs(blockcheck.tls_context(), good)    # and this one is kept
        self.assertEqual(make.call_count, 2)

    def test_the_unchecked_context_needs_no_ca_certificates(self):
        empty = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        with patch.object(blockcheck.ssl, "create_default_context", return_value=empty) as make:
            blockcheck.tls_context(verify=False)
            blockcheck.tls_context(verify=False)
        self.assertEqual(make.call_count, 1)

    def test_checks_use_it(self):
        seen = []

        async def refuse(*args, **kwargs):
            seen.append(kwargs.get("ssl"))
            raise OSError("no network in this test")

        async def checks():
            for url in ("smtp://mail.test:465", "imaps://mail.test", "https://mail.test"):
                await bot.check_ssl_expiry(url)

        with patch.object(bot, "_open_pinned_streams", refuse), patch.object(bot, "_open_pinned_connection", refuse):
            asyncio.run(checks())
        self.assertEqual(len(seen), 3)
        self.assertTrue(all(ctx is blockcheck.tls_context() for ctx in seen))


class TestPingOrder(unittest.TestCase):
    def setUp(self):
        bot._ping_method.clear()
        self.addCleanup(bot._ping_method.clear)
        self.raw = MagicMock()
        self.raw.ping = AsyncMock(return_value=0.02)
        self.dgram = AsyncMock(return_value=0.01)
        self.binary = AsyncMock(return_value=([0.03], None))
        for p in (patch.object(bot, "aioping", self.raw), patch.object(bot, "_dgram_ping", self.dgram),
                  patch.object(bot, "_ping_binary_series", self.binary), patch.object(bot, "PING_SPACING", 0)):
            p.start()
            self.addCleanup(p.stop)

    def ping(self, ip="192.0.2.1"):
        return asyncio.run(bot.ping_series(ip, count=3))

    def test_datagram_socket_first(self):
        self.assertEqual(self.ping(), ([0.01] * 3, None))
        self.raw.ping.assert_not_awaited()

    def test_raw_fallback_is_remembered(self):
        self.dgram.side_effect = bot.PingSocketUnavailable("Permission denied")
        self.assertEqual(self.ping(), ([0.02] * 3, None))
        self.dgram.reset_mock()
        self.assertEqual(self.ping(), ([0.02] * 3, None))
        self.dgram.assert_not_awaited()

    def test_remembered_method_that_stops_working_is_replaced(self):
        self.dgram.side_effect = bot.PingSocketUnavailable("Permission denied")
        self.ping()
        self.dgram.side_effect = None
        self.raw.ping.side_effect = PermissionError("Operation not permitted")
        self.assertEqual(self.ping(), ([0.01] * 3, None))
        self.assertIs(bot._ping_method[False], bot._dgram_ping_once)

    def test_silent_datagram_socket_is_retried_with_raw_until_something_answers(self):
        self.dgram.side_effect = asyncio.TimeoutError
        self.assertEqual(self.ping(), ([0.02] * 3, None))
        self.assertIs(bot._ping_method[False], bot._aioping_once)

    def test_proven_method_is_not_retried_for_a_silent_target(self):
        self.ping()
        self.dgram.side_effect = asyncio.TimeoutError
        self.assertEqual(self.ping(), ([], None))
        self.raw.ping.assert_not_awaited()
        self.binary.assert_not_awaited()

    def test_concurrent_series_at_start_do_not_fail_falsely(self):
        # The datagram socket stays silent here. The first series finds the raw socket and remembers it
        # while the second still waits on the datagram socket: that silence must not be its result.
        async def dgram(ip, timeout):
            if ip == "2001:db8::2":
                await asyncio.sleep(0.05)
            raise asyncio.TimeoutError

        self.dgram.side_effect = dgram

        async def both():
            return await asyncio.gather(bot.ping_series("2001:db8::1", count=3),
                                        bot.ping_series("2001:db8::2", count=3))

        self.assertEqual(asyncio.run(both()), [([0.02] * 3, None)] * 2)
        self.assertIs(bot._ping_method[True], bot._aioping_once)

    def test_the_first_answer_stands_when_no_method_gets_a_reply(self):
        self.dgram.side_effect = OSError(101, "Network is unreachable")
        self.raw.ping.side_effect = PermissionError("Operation not permitted")
        self.assertEqual(self.ping(), ([], "Network is unreachable"))
        self.binary.assert_not_awaited()
        self.assertEqual(bot._ping_method, {})

    def test_ping_binary_when_no_socket_opens(self):
        self.dgram.side_effect = bot.PingSocketUnavailable("Permission denied")
        self.raw.ping.side_effect = PermissionError("Operation not permitted")
        self.assertEqual(self.ping(), ([0.03], None))

    def test_ipv4_and_ipv6_are_remembered_apart(self):
        self.ping()
        self.dgram.side_effect = bot.PingSocketUnavailable("no ping sockets for IPv6")
        self.ping("2001:db8::1")
        self.assertIs(bot._ping_method[False], bot._dgram_ping_once)
        self.assertIs(bot._ping_method[True], bot._aioping_once)


if __name__ == "__main__":
    unittest.main()
