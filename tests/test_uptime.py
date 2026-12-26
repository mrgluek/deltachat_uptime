import os
import sys
import socket
import json
import unittest
import time
import datetime
import asyncio
import sqlite3
from unittest.mock import AsyncMock, MagicMock, patch, ANY

# Setup test environment
TEST_DB = "test_uptime.db"
os.environ["DB_PATH"] = TEST_DB

# Mock packages if not installed
try:
    import deltachat2
except ImportError:
    mock_deltachat2 = MagicMock()
    class MsgData:
        def __init__(self, text="", file="", override_sender_name=None):
            self.text = text
            self.file = file
            self.override_sender_name = override_sender_name
    mock_deltachat2.MsgData = MsgData
    sys.modules['deltachat2'] = mock_deltachat2

try:
    import deltabot_cli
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
        def start(self):
            pass
    mock_deltabot_cli = MagicMock()
    mock_deltabot_cli.BotCli = MockBotCli
    sys.modules['deltabot_cli'] = mock_deltabot_cli

try:
    import emoji
except ImportError:
    sys.modules['emoji'] = MagicMock()

try:
    import aiohttp
    from aiohttp import web
except ImportError:
    mock_aiohttp = MagicMock()
    mock_web = MagicMock()
    mock_aiohttp.web = mock_web
    sys.modules['aiohttp'] = mock_aiohttp
    sys.modules['aiohttp.web'] = mock_web

try:
    import aioping
except ImportError:
    sys.modules['aioping'] = MagicMock()

try:
    import qrcode
except ImportError:
    sys.modules['qrcode'] = MagicMock()

# Add parent directory to sys.path so we can import database and bot
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import database
import bot
from test_peer_seam import inline_peer_metrics


def _backdate_outage(conn, r_id, down_since):
    """Make the current outage of r_id start at down_since (resource created just before it)."""
    conn.execute("UPDATE resources SET last_changed = ?, created_at = ? WHERE id = ?", (down_since, down_since - 100, r_id))
    conn.execute("UPDATE downtime_events SET went_down_at = ? WHERE resource_id = ? AND went_up_at IS NULL", (down_since, r_id))


class TestUptimeBot(unittest.TestCase):
    def setUp(self):
        inline_peer_metrics(self)
        database.close_db()
        database.DB_PATH = TEST_DB
        database.init_db()
        self._selftest = (bot._icmp_selftest_ok, bot._icmp_selftest_at)
        bot._icmp_selftest_ok, bot._icmp_selftest_at = True, time.monotonic()  # no ICMP self-test pass here
        self.addCleanup(lambda: setattr(bot, "_icmp_selftest_ok", self._selftest[0]))
        self.addCleanup(lambda: setattr(bot, "_icmp_selftest_at", self._selftest[1]))
        bot._chat_ping_anti_spam.clear()
        bot._command_windows.clear()
        bot._command_warnings.clear()
        bot._stale_checked_at.clear()
        bot._quorum_ctx.update(at=float("-inf"))
        database._transport_stats_buffer.clear()
        # Unit tests mock the network; give probe connections a public address without real DNS
        bot._dns_cache.clear()
        dns_patcher = patch('bot.resolve_host_safe', unittest.mock.AsyncMock(return_value=["93.184.216.34"]))
        dns_patcher.start()
        self.addCleanup(dns_patcher.stop)

    def tearDown(self):
        database.close_db()
        if os.path.exists(TEST_DB):
            try:
                os.remove(TEST_DB)
            except OSError:
                pass
        # Clean WAL and shared memory files if they exist
        for suffix in ["-wal", "-shm"]:
            fpath = TEST_DB + suffix
            if os.path.exists(fpath):
                try:
                    os.remove(fpath)
                except OSError:
                    pass

    def test_parse_target(self):
        # 1. HTTP/HTTPS targets
        self.assertEqual(bot.parse_target("http://google.com"), ("http", "http://google.com"))
        self.assertEqual(bot.parse_target("https://my-app.info/health"), ("http", "https://my-app.info/health"))
        
        # 2. TCP targets
        self.assertEqual(bot.parse_target("127.0.0.1:8080"), ("tcp", "127.0.0.1:8080"))
        self.assertEqual(bot.parse_target("gluek.info:22"), ("tcp", "gluek.info:22"))
        
        # 3. Ping targets
        self.assertEqual(bot.parse_target("gluek.info"), ("ping", "gluek.info"))
        self.assertEqual(bot.parse_target("8.8.8.8"), ("ping", "8.8.8.8"))
        
        # 3b. IPv6: bare / bracketed address = ping, [address]:port = TCP (normalized)
        self.assertEqual(bot.parse_target("2a00:da00:f443:e900::1"), ("ping", "2a00:da00:f443:e900::1"))
        self.assertEqual(bot.parse_target("[2A00:DA00:F443:E900:0::1]"), ("ping", "2a00:da00:f443:e900::1"))
        self.assertEqual(bot.parse_target("[2a00:da00:f443:e900::1]:22"), ("tcp", "[2a00:da00:f443:e900::1]:22"))
        self.assertEqual(bot.parse_target("http://[2a00::1]:8080/"), ("http", "http://[2a00::1]:8080/"))
        self.assertEqual(bot.target_type("[2a00::1]:22"), "tcp")
        self.assertEqual(bot.target_type("2a00::1"), "ping")

        # 4. Invalid targets
        for bad in ("[example.com]:22", "[2a00::1]:0", "[2a00::1]:70000", "-6", "a:b:22", "2a00::1::2"):
            with self.assertRaises(ValueError, msg=bad):
                bot.parse_target(bad)
        with self.assertRaises(ValueError):
            bot.parse_target("")
        with self.assertRaises(ValueError):
            bot.parse_target("invalid target name with spaces")
        with self.assertRaises(ValueError):
            bot.parse_target("gluek.info:invalidport")

    def test_format_duration(self):
        self.assertEqual(bot.format_duration(45), "45s")
        self.assertEqual(bot.format_duration(90), "1m 30s")
        self.assertEqual(bot.format_duration(3665), "1h 1m")

    def test_database_chat_tokens(self):
        chat_id_1 = 12345
        chat_id_2 = 67890
        
        # Generating and retrieving tokens
        token_1 = database.get_or_create_chat_token(chat_id_1)
        self.assertEqual(len(token_1), 12)
        
        # Retrieve again -> should be the same
        self.assertEqual(database.get_or_create_chat_token(chat_id_1), token_1)
        
        # Generating for chat 2 -> should be different
        token_2 = database.get_or_create_chat_token(chat_id_2)
        self.assertNotEqual(token_1, token_2)
        
        # Mapping token back to chat ID
        self.assertEqual(database.get_chat_id_by_token(token_1), chat_id_1)
        self.assertEqual(database.get_chat_id_by_token(token_2), chat_id_2)
        self.assertIsNone(database.get_chat_id_by_token("nonexistent"))

    def test_database_resources(self):
        chat_id = 999
        
        # Add resource
        r_id = database.add_resource(chat_id, "https://gluek.info", "Gluek Main Page", "http")
        self.assertIsNotNone(r_id)
        
        # Add duplicate resource -> should fail and return None
        dup_id = database.add_resource(chat_id, "https://gluek.info", "Gluek Dup", "http")
        self.assertIsNone(dup_id)
        
        # Retrieve resources for chat
        res = database.get_resources(chat_id)
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0]["id"], r_id)
        self.assertEqual(res[0]["name"], "Gluek Main Page")
        self.assertEqual(res[0]["status"], "unknown")
        
        # Retrieve all resources
        all_res = database.get_all_resources()
        self.assertIn(r_id, [r["id"] for r in all_res])
        
        # Delete resource
        deleted = database.delete_resource(chat_id, r_id)
        self.assertTrue(deleted)
        
        # Retrieve again -> should be empty
        self.assertEqual(len(database.get_resources(chat_id)), 0)

    def test_uptime_math(self):
        chat_id = 888
        now = int(time.time())
        
        # Add resource
        r_id = database.add_resource(chat_id, "https://google.com", "Google Test", "http")
        self.assertIsNotNone(r_id)
        
        # Override SQLite DEFAULT created_at constraint manually for tracking duration
        conn = database.sqlite3.connect(TEST_DB)
        cursor = conn.cursor()
        cursor.execute("UPDATE resources SET created_at = ? WHERE id = ?", (now - 200, r_id))
        conn.commit()
        conn.close()
        
        # Case 1: Brand new resource with no downtime has 100% uptime
        with patch('time.time', return_value=now):
            self.assertEqual(database.get_resource_uptime_30d(r_id), 100.0)
        
        # Case 2: Transition to DOWN 100 seconds ago, and still DOWN
        with patch('time.time', return_value=now - 100):
            database.update_resource_status(r_id, "down", 1)
            
        # Overall uptime should be less than 100.0%
        with patch('time.time', return_value=now):
            uptime = database.get_resource_uptime_30d(r_id)
            self.assertTrue(0.0 <= uptime < 100.0)
            
        # Case 3: Transition to UP 50 seconds ago (recovered)
        with patch('time.time', return_value=now - 50):
            database.update_resource_status(r_id, "up", 0)
            
        with patch('time.time', return_value=now):
            # Total tracking time is 200s (now - created_at).
            # Downtime was from now-100 to now-50 (50s).
            # Uptime should be (200 - 50) / 200 = 75.0%
            uptime = database.get_resource_uptime_30d(r_id)
            self.assertAlmostEqual(uptime, 75.0, places=1)

    @patch('bot._is_dc_admin')
    @patch('bot._dc_send_msg_with_stats')
    def test_url_command(self, mock_send_with_stats, mock_is_admin):
        mock_is_admin.return_value = True
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.payload = "https://up.gluek.info"
        
        bot.url_command(mock_bot, 1, mock_event)
        self.assertEqual(database.get_config("base_url"), "https://up.gluek.info")

    @patch('bot._is_dc_admin')
    @patch('bot._dc_send_msg_with_stats')
    def test_deprecated_relay_commands(self, mock_send_with_stats, mock_is_admin):
        mock_is_admin.return_value = True
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg = MagicMock()
        mock_event.msg.from_id = 123
        mock_event.msg.chat_id = 456

        for handler, cmd in ((bot.resilient_command, "/resilient"), (bot.setprimary_command, "/setprimary")):
            mock_event.payload = "on" if cmd == "/resilient" else "relay@example.org"
            handler(mock_bot, 1, mock_event)
            args, kwargs = mock_send_with_stats.call_args
            self.assertIn(f"{cmd} is deprecated and disabled", args[3].text)
            self.assertIn("/rmtransport", args[3].text)
        self.assertIsNone(database.get_config("resilient"))
        mock_bot.rpc.set_config.assert_not_called()

    @patch('bot._is_dc_admin')
    @patch('bot._dc_send_msg_with_stats')
    def test_transports_command_lists_sending_order(self, mock_send_with_stats, mock_is_admin):
        mock_is_admin.return_value = True
        mock_bot = MagicMock()
        mock_bot.rpc.list_transports.return_value = [
            {"addr": "uptimebot@chatmail.uk"},
            {"addr": "uptimebot@chat.gluek.info"}
        ]
        mock_bot.rpc.get_connectivity.return_value = 3000
        mock_bot.rpc.get_connectivity_html.return_value = '<div class="green dot"><b>chatmail.uk:</b> Connected</div><div class="green dot"><b>chat.gluek.info:</b> Connected</div>'

        mock_event = MagicMock()
        mock_event.msg.from_id = 123
        mock_event.msg.chat_id = 456

        # Without the core database the sending relay is unknown; the report still lists the relays.
        bot.transports_command(mock_bot, 1, mock_event)
        text = mock_send_with_stats.call_args[0][3].text
        self.assertIn("🔌 **Mail Relays (Transports)**", text)
        self.assertIn("`uptimebot@chat.gluek.info`", text)
        self.assertIn("`uptimebot@chatmail.uk`", text)
        self.assertIn("could not read the core database", text)
        self.assertNotIn("Sent:", text)

    def test_send_msg_is_not_patched(self):
        self.assertFalse(hasattr(bot, "_setup_resilient_mode"))
        self.assertFalse(hasattr(bot, "on_msg_failed"))

    @patch('bot._is_dc_admin')
    @patch('bot._dc_send_msg_with_stats')
    def test_sync_command_and_rate_limit(self, mock_send_with_stats, mock_is_admin):
        chat_id = 777
        mock_bot = MagicMock()
        mock_chat_info = MagicMock()
        mock_chat_info.chat_type = "Group"
        mock_bot.rpc.get_basic_chat_info.return_value = mock_chat_info
        
        # Add some initial resources
        database.add_resource(chat_id, "https://google.com", "Google", "http")
        database.add_resource(chat_id, "8.8.8.8", "DNS", "ping")
        
        # Clear rate-limiting cache for this test
        bot.last_sync_times.clear()
        
        # Scenario 1: First sync trigger by non-admin should work
        mock_is_admin.return_value = False
        mock_event = MagicMock()
        mock_event.msg.chat_id = chat_id
        mock_event.msg.from_id = 999  # Non-admin
        
        bot.sync_command(mock_bot, 1, mock_event)
        
        # Verify message sent with sync data
        self.assertTrue(mock_send_with_stats.called)
        sent_data = mock_send_with_stats.call_args[0][3]
        self.assertIn("[UPTIME_BOT_SYNC_DATA]", sent_data.text)
        self.assertIn("https://google.com", sent_data.text)
        self.assertIn("8.8.8.8", sent_data.text)
        
        # Reset mock
        mock_send_with_stats.reset_mock()
        
        # Scenario 2: Second sync trigger by non-admin immediately should be rate-limited
        bot.sync_command(mock_bot, 1, mock_event)
        self.assertTrue(mock_send_with_stats.called)
        sent_data = mock_send_with_stats.call_args[0][3]
        self.assertIn("rate-limited", sent_data.text)
        
        # Reset mock
        mock_send_with_stats.reset_mock()
        
        # Scenario 3: Admin trigger immediately after should bypass rate limit
        mock_is_admin.return_value = True
        admin_event = MagicMock()
        admin_event.msg.chat_id = chat_id
        admin_event.msg.from_id = 111  # Admin
        
        bot.sync_command(mock_bot, 1, admin_event)
        self.assertTrue(mock_send_with_stats.called)
        sent_data = mock_send_with_stats.call_args[0][3]
        self.assertIn("[UPTIME_BOT_SYNC_DATA]", sent_data.text)

    @patch('bot._dc_send_msg_with_stats')
    def test_sync_parsing_in_on_new_message(self, mock_send_with_stats):
        chat_id = 888
        mock_bot = MagicMock()
        
        # Create a mock event representing a sync payload from another bot
        mock_event = MagicMock()
        mock_event.msg.chat_id = chat_id
        mock_event.msg.from_id = 555  # From another bot (not 1)
        mock_event.msg.is_info = False
        
        sync_payload = (
            "🔄 **Uptime Bot Synchronization**\n"
            "[UPTIME_BOT_SYNC_DATA]\n"
            '[{"url": "https://new-resource.org", "name": "New Resource", "type": "http", "interval": 60}]\n'
            "[/UPTIME_BOT_SYNC_DATA]"
        )
        mock_event.msg.text = sync_payload
        
        # Trigger on_new_message
        bot.on_new_message(mock_bot, 1, mock_event)
        
        # Verify it was added to database
        resources = database.get_resources(chat_id)
        self.assertEqual(len(resources), 1)
        self.assertEqual(resources[0]["url"], "https://new-resource.org")
        self.assertEqual(resources[0]["name"], "New Resource")
        self.assertEqual(resources[0]["type"], "http")
        
        # Verify sync complete message was sent
        self.assertTrue(mock_send_with_stats.called)
        sent_data = mock_send_with_stats.call_args[0][3]
        self.assertIn("Sync Complete!", sent_data.text)
        self.assertIn("new-resource.org", sent_data.text)
        
        # Reset database and mock
        database.delete_resource(chat_id, resources[0]["id"])
        mock_send_with_stats.reset_mock()
        
        # Scenario: Message sent by self (from_id == 1) should be ignored
        mock_event_self = MagicMock()
        mock_event_self.msg.chat_id = chat_id
        mock_event_self.msg.from_id = 1  # Self
        mock_event_self.msg.is_info = False
        mock_event_self.msg.text = sync_payload
        
        bot.on_new_message(mock_bot, 1, mock_event_self)
        
        # Verify nothing was added
        self.assertEqual(len(database.get_resources(chat_id)), 0)
        self.assertFalse(mock_send_with_stats.called)

    @patch('bot._dc_send_msg_with_stats')
    def test_sync_validation_security(self, mock_send_with_stats):
        chat_id = 999
        mock_bot = MagicMock()
        
        # Test 1: Malicious interval (1s) should be forced to 60s
        # Test 2: Invalid URL should be skipped
        # Test 3: Mismatched type (google.com http) should be skipped (since google.com is ping, not http)
        mock_event = MagicMock()
        mock_event.msg.chat_id = chat_id
        mock_event.msg.from_id = 555
        mock_event.msg.is_info = False
        
        sync_payload = (
            "🔄 **Uptime Bot Synchronization**\n"
            "[UPTIME_BOT_SYNC_DATA]\n"
            '['
            '  {"url": "https://valid-target.org", "name": "Valid", "type": "http", "interval": 1},'
            '  {"url": "invalid-url-here", "name": "Invalid URL", "type": "http", "interval": 60},'
            '  {"url": "google.com", "name": "Mismatched Type", "type": "http", "interval": 60}'
            ']\n'
            "[/UPTIME_BOT_SYNC_DATA]"
        )
        mock_event.msg.text = sync_payload
        
        bot.on_new_message(mock_bot, 1, mock_event)
        
        # Verify only the valid target was added
        resources = database.get_resources(chat_id)
        self.assertEqual(len(resources), 1)
        self.assertEqual(resources[0]["url"], "https://valid-target.org")
        
        # Verify interval was forced to 60 (not 1)
        self.assertEqual(resources[0]["interval"], 60)
        
        # Clean up database
        database.delete_resource(chat_id, resources[0]["id"])

    @patch.dict('os.environ', {
        'DISPLAY_NAME': 'Custom Bot Name',
        'STATUS_TEXT': 'Custom status info text',
        'AVATAR_PATH': 'custom_icon.png'
    })
    @patch('os.path.exists')
    # on_init starts the monitoring and web server threads. Real ones outlive this test and keep
    # writing to SQLite while later tests delete the DB files under them: SIGBUS in walIndexAppend.
    @patch('bot.threading.Thread')
    def test_profile_customization(self, mock_thread, mock_exists):
        mock_exists.side_effect = lambda path: 'custom_icon.png' in path or 'icon.png' in path
        
        mock_bot = MagicMock()
        mock_bot.rpc.get_all_account_ids.return_value = [1]
        
        # Trigger on_init
        bot.on_init(mock_bot, [])
        
        # Verify set_config calls
        calls = mock_bot.rpc.set_config.call_args_list
        config_dict = {call[0][1]: call[0][2] for call in calls}
        
        self.assertEqual(config_dict.get("displayname"), "Custom Bot Name")
        self.assertEqual(config_dict.get("selfstatus"), "Custom status info text")
        self.assertTrue(config_dict.get("selfavatar").endswith("custom_icon.png"))

    def test_is_group_chat(self):
        # 1. Test dictionary format
        self.assertFalse(bot.is_group_chat({"type": 1}))
        self.assertTrue(bot.is_group_chat({"type": 2}))
        self.assertTrue(bot.is_group_chat({"type": 3}))
        self.assertFalse(bot.is_group_chat({"chat_type": "Single"}))
        self.assertTrue(bot.is_group_chat({"chat_type": "Group"}))
        self.assertFalse(bot.is_group_chat({}))

        # 2. Test object format
        class MockChat:
            def __init__(self, c_type=None, chat_type=None):
                if c_type is not None:
                    self.type = c_type
                if chat_type is not None:
                    self.chat_type = chat_type
                    
        self.assertFalse(bot.is_group_chat(MockChat(c_type=1)))
        self.assertTrue(bot.is_group_chat(MockChat(c_type=2)))
        self.assertFalse(bot.is_group_chat(MockChat(chat_type="Single")))
        self.assertTrue(bot.is_group_chat(MockChat(chat_type="Group")))
        self.assertFalse(bot.is_group_chat(MockChat()))

    def test_user_agent_header(self):
        self.assertEqual(
            bot.USER_AGENT,
            f"Delta Chat Uptime Monitor/{bot.VERSION} (+https://git.gluek.info/gluek/deltachat_uptime)"
        )
        # Services like Hiddify reject any User-Agent containing "bot"
        self.assertNotIn("bot", bot.USER_AGENT.lower())

    def test_database_ssl_fields(self):
        chat_id = 777
        r_id = database.add_resource(chat_id, "https://ssl-test.org", "SSL Site", "http")
        self.assertIsNotNone(r_id)
        
        # Initial SSL fields should be None / default
        res = database.get_resources(chat_id)
        self.assertEqual(len(res), 1)
        self.assertIsNone(res[0]["ssl_expiry_date"])
        self.assertIsNone(res[0]["ssl_last_checked"])
        self.assertEqual(res[0]["ssl_alert_state"], 0)
        
        # Update SSL info
        now_ts = int(time.time())
        exp_ts = now_ts + 86400 * 30
        database.update_resource_ssl(r_id, exp_ts, now_ts, 7)
        
        res = database.get_resources(chat_id)
        self.assertEqual(res[0]["ssl_expiry_date"], exp_ts)
        self.assertEqual(res[0]["ssl_last_checked"], now_ts)
        self.assertEqual(res[0]["ssl_alert_state"], 7)
        
        # Update alert state only
        database.update_ssl_alert_state(r_id, 3)
        res = database.get_resources(chat_id)
        self.assertEqual(res[0]["ssl_alert_state"], 3)

    def test_check_ssl_expiry(self):
        import datetime
        mock_cert = {"notAfter": "Aug 20 12:00:00 2026 GMT"}
        expected_dt = datetime.datetime(2026, 8, 20, 12, 0, 0, tzinfo=datetime.timezone.utc)
        expected_ts = int(expected_dt.timestamp())
        
        mock_ssl_obj = MagicMock()
        mock_ssl_obj.getpeercert.return_value = mock_cert
        
        mock_writer = MagicMock()
        mock_writer.get_extra_info.return_value = mock_ssl_obj
        mock_writer.wait_closed = MagicMock()
        
        # Async coroutine for open_connection
        async def mock_open_conn(*args, **kwargs):
            return MagicMock(), mock_writer
            
        with patch('asyncio.open_connection', side_effect=mock_open_conn):
            import asyncio
            ts, err = asyncio.run(bot.check_ssl_expiry("https://valid-ssl.com"))
            self.assertEqual(ts, expected_ts)
            self.assertIsNone(err)

    def test_check_ssl_expiry_errors(self):
        import ssl
        import asyncio
        
        # 1. Invalid hostname
        ts, err = asyncio.run(bot.check_ssl_expiry("http://"))
        self.assertIsNone(ts)
        self.assertIn("Invalid hostname", err)
        
        # 2. SSLCertVerificationError
        async def mock_ssl_err(*args, **kwargs):
            raise ssl.SSLCertVerificationError("certificate has expired")
            
        with patch('asyncio.open_connection', side_effect=mock_ssl_err):
            ts, err = asyncio.run(bot.check_ssl_expiry("https://expired.org"))
            self.assertIsNone(ts)
            self.assertIn("SSL verification error", err)
            
        # 3. TimeoutError
        async def mock_timeout(*args, **kwargs):
            raise asyncio.TimeoutError()
            
        with patch('asyncio.open_connection', side_effect=mock_timeout):
            ts, err = asyncio.run(bot.check_ssl_expiry("https://timeout.org"))
            self.assertIsNone(ts)
            self.assertIn("SSL check timeout", err)

    def test_ssl_alert_transitions_and_renewal(self):
        import asyncio
        chat_id = 54321
        r_id = database.add_resource(chat_id, "https://monitored-site.com", "My Site", "http")
        
        # Mock bot instance for notifications
        mock_bot = MagicMock()
        bot.dc_bot_instance = mock_bot
        bot.dc_accid = 1
        
        now = int(time.time())
        semaphore = asyncio.Semaphore(10)
        
        # Helper to run check_group_task
        def run_group_check(expiry_offset_days):
            fake_exp = now + int(expiry_offset_days * 86400)
            mock_cert = {"notAfter": datetime.datetime.fromtimestamp(fake_exp, tz=datetime.timezone.utc).strftime('%b %d %H:%M:%S %Y GMT')}
            mock_ssl_obj = MagicMock()
            mock_ssl_obj.getpeercert.return_value = mock_cert
            mock_writer = MagicMock()
            mock_writer.get_extra_info.return_value = mock_ssl_obj
            
            async def mock_open_conn(*args, **kwargs):
                return MagicMock(), mock_writer
                
            with patch('asyncio.open_connection', side_effect=mock_open_conn), \
                 patch('bot.run_single_check', return_value=(True, "200 - OK")):
                res_list = database.get_resources(chat_id)
                asyncio.run(bot.check_group_task(res_list, semaphore))
                
        # 1. 30 days remaining -> no alert (state 0)
        run_group_check(30)
        r = database.get_resources(chat_id)[0]
        self.assertEqual(r["ssl_alert_state"], 0)
        mock_bot.rpc.send_msg.assert_not_called()
        
        # 2. 6 days remaining -> 7-day alert (state 7)
        # Advance ssl_last_checked so check runs
        database.update_resource_ssl(r_id, r["ssl_expiry_date"], now - 4000, r["ssl_alert_state"])
        run_group_check(6)
        r = database.get_resources(chat_id)[0]
        self.assertEqual(r["ssl_alert_state"], 7)
        self.assertEqual(mock_bot.rpc.send_msg.call_count, 1)
        alert_text = mock_bot.rpc.send_msg.call_args[0][2].text
        self.assertIn("7 Days", alert_text)
        
        # 3. 5.5 days remaining -> no duplicate alert (still state 7)
        database.update_resource_ssl(r_id, r["ssl_expiry_date"], now - 4000, r["ssl_alert_state"])
        run_group_check(5.5)
        r = database.get_resources(chat_id)[0]
        self.assertEqual(r["ssl_alert_state"], 7)
        self.assertEqual(mock_bot.rpc.send_msg.call_count, 1) # count remains 1
        
        # 4. 2 days remaining -> 3-day alert (state 3)
        database.update_resource_ssl(r_id, r["ssl_expiry_date"], now - 4000, r["ssl_alert_state"])
        run_group_check(2)
        r = database.get_resources(chat_id)[0]
        self.assertEqual(r["ssl_alert_state"], 3)
        self.assertEqual(mock_bot.rpc.send_msg.call_count, 2)
        alert_text = mock_bot.rpc.send_msg.call_args[0][2].text
        self.assertIn("3 Days", alert_text)
        
        # 5. 0.5 days remaining (12h) -> 1-day alert (state 1)
        database.update_resource_ssl(r_id, r["ssl_expiry_date"], now - 4000, r["ssl_alert_state"])
        run_group_check(0.5)
        r = database.get_resources(chat_id)[0]
        self.assertEqual(r["ssl_alert_state"], 1)
        self.assertEqual(mock_bot.rpc.send_msg.call_count, 3)
        alert_text = mock_bot.rpc.send_msg.call_args[0][2].text
        self.assertIn("24 Hours", alert_text)
        
        # 6. -0.1 days remaining (expired) -> Expired alert (state -1)
        database.update_resource_ssl(r_id, r["ssl_expiry_date"], now - 4000, r["ssl_alert_state"])
        run_group_check(-0.1)
        r = database.get_resources(chat_id)[0]
        self.assertEqual(r["ssl_alert_state"], -1)
        self.assertEqual(mock_bot.rpc.send_msg.call_count, 4)
        alert_text = mock_bot.rpc.send_msg.call_args[0][2].text
        self.assertIn("Expired", alert_text)
        
        # 7. Certificate renewed (90 days remaining) -> Reset alert state to 0
        database.update_resource_ssl(r_id, r["ssl_expiry_date"], now - 4000, r["ssl_alert_state"])
        run_group_check(90)
        r = database.get_resources(chat_id)[0]
        self.assertEqual(r["ssl_alert_state"], 0)
        self.assertEqual(mock_bot.rpc.send_msg.call_count, 4) # no extra alert sent on quiet reset

    def test_list_command_ssl_formatting(self):
        chat_id = 6666
        now = int(time.time())
        
        # 1. HTTPS with valid cert (>7d)
        r1 = database.add_resource(chat_id, "https://site-valid.com", "Site Valid", "http")
        database.update_resource_ssl(r1, now + 86400 * 60 + 60, now, 0)
        
        # 2. HTTPS with expiring cert (2d)
        r2 = database.add_resource(chat_id, "https://site-expiring.com", "Site Expiring", "http")
        database.update_resource_ssl(r2, now + 86400 * 2 + 60, now, 3)
        
        # 3. HTTPS with expired cert (-1d)
        r3 = database.add_resource(chat_id, "https://site-expired.com", "Site Expired", "http")
        database.update_resource_ssl(r3, now - 86400 * 1, now, -1)
        
        # 4. HTTP without SSL
        r4 = database.add_resource(chat_id, "http://plain-http.com", "Plain HTTP", "http")
        
        mock_bot = MagicMock()
        mock_bot.rpc.get_config.return_value = "bot@example.com"
        mock_event = MagicMock()
        mock_event.msg.chat_id = chat_id
        
        bot.list_command(mock_bot, 1, mock_event)
        
        calls = mock_bot.rpc.send_msg.call_args_list
        self.assertEqual(len(calls), 1)
        text = calls[0][0][2].text
        
        self.assertIn("Site Valid", text)
        self.assertIn("🔒 `60d` left", text)
        self.assertIn("Site Expiring", text)
        self.assertIn("⚠️ `2d` left", text)
        self.assertIn("Site Expired", text)
        self.assertIn("🚨 Expired", text)
        self.assertIn("Plain HTTP", text)
        # Plain HTTP should not have SSL tag
        self.assertNotIn("Plain HTTP**\n  Target: `http://plain-http.com` (HTTP)\n  Uptime 30d: `100.00%` | Status: `UNKNOWN` | SSL", text)

    def test_database_down_msg_id(self):
        chat_id = 9988
        r_id = database.add_resource(chat_id, "https://msg-track.org", "Track Site", "http")
        self.assertIsNotNone(r_id)
        
        # Initial last_down_msg_id should be None
        res = database.get_resources(chat_id)
        self.assertEqual(len(res), 1)
        self.assertIsNone(res[0]["last_down_msg_id"])
        
        # Update last_down_msg_id
        database.update_resource_down_msg_id(r_id, 45678)
        res = database.get_resources(chat_id)
        self.assertEqual(res[0]["last_down_msg_id"], 45678)
        
        # Reset to None
        database.update_resource_down_msg_id(r_id, None)
        res = database.get_resources(chat_id)
        self.assertIsNone(res[0]["last_down_msg_id"])

    def test_check_host_internet_connectivity(self):
        import asyncio
        self.enterContext(patch.dict(os.environ, {"TCP_RELIABLE": "1"}))  # no TCP self-test pass here
        bot._canary_last_checked = 0.0
        bot._host_outage_active = False
        
        # Case 1: Online - open_connection succeeds
        mock_writer = MagicMock()
        mock_writer.wait_closed = MagicMock()
        async def mock_open_conn(*args, **kwargs):
            return MagicMock(), mock_writer
            
        with patch('asyncio.open_connection', side_effect=mock_open_conn):
            is_online = asyncio.run(bot.check_host_internet_connectivity(timeout=1.0, max_age=0.0))
            self.assertTrue(is_online)
            self.assertFalse(bot._host_outage_active)
            
        # Case 2: Offline - open_connection fails for all canaries
        bot._canary_last_checked = 0.0
        async def mock_open_conn_fail(*args, **kwargs):
            raise OSError("Network unreachable")
            
        with patch('asyncio.open_connection', side_effect=mock_open_conn_fail):
            is_online = asyncio.run(bot.check_host_internet_connectivity(timeout=1.0, max_age=0.0))
            self.assertFalse(is_online)
            self.assertTrue(bot._host_outage_active)

    def test_host_outage_suppression(self):
        import asyncio
        chat_id = 1122
        r_id = database.add_resource(chat_id, "https://outage-test.org", "Outage Test", "http")
        database.update_resource_status(r_id, "up", 0)
        
        mock_bot = MagicMock()
        bot.dc_bot_instance = mock_bot
        bot.dc_accid = 1
        
        # Simulate target check failing AND host internet being down
        with patch('bot.run_single_check', return_value=(False, "Connection timeout")), \
             patch('bot.check_host_internet_connectivity', return_value=False), \
             patch('asyncio.sleep', return_value=None):
            res_list = database.get_resources(chat_id)
            semaphore = asyncio.Semaphore(5)
            asyncio.run(bot.check_group_task(res_list, semaphore))
            
        # Resource should NOT transition to DOWN in DB
        res = database.get_resources(chat_id)[0]
        self.assertEqual(res["status"], "up")
        
        # No alert message should have been sent to chat
        mock_bot.rpc.send_msg.assert_not_called()
        mock_bot.rpc.send_edit_request.assert_not_called()

    def test_incident_database_operations(self):
        chat_id = 9911
        inc_id = database.create_incident(chat_id)
        self.assertIsInstance(inc_id, int)
        
        active = database.get_active_incident(chat_id)
        self.assertIsNotNone(active)
        self.assertEqual(active["id"], inc_id)
        self.assertEqual(active["status"], "ongoing")
        self.assertIsNone(active["msg_id"])
        
        database.update_incident_msg_id(inc_id, 45678)
        active = database.get_active_incident(chat_id)
        self.assertEqual(active["msg_id"], 45678)
        
        database.resolve_incident(inc_id, summary="Resolved all")
        active_after = database.get_active_incident(chat_id)
        self.assertIsNone(active_after)
        
        recent = database.get_recent_incidents(chat_id, limit=5)
        self.assertEqual(len(recent), 1)
        self.assertEqual(recent[0]["id"], inc_id)
        self.assertEqual(recent[0]["status"], "resolved")
        self.assertEqual(recent[0]["summary"], "Resolved all")

    def test_downtime_events_error_reason_and_history(self):
        chat_id = 9922
        r_id = database.add_resource(chat_id, "https://failing.org", "Failing Site", "http")
        
        # Trigger DOWN with error reason
        database.update_resource_status(r_id, "down", 1, error_msg="Timeout after 10s")
        events = database.get_resource_downtime_events(r_id)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["error_msg"], "Timeout after 10s")
        self.assertIsNone(events[0]["went_up_at"])
        
        # Trigger UP
        database.update_resource_status(r_id, "up", 0, error_msg="200 - OK")
        events_after = database.get_resource_downtime_events(r_id)
        self.assertEqual(len(events_after), 1)
        self.assertIsNotNone(events_after[0]["went_up_at"])

    def test_incident_lifecycle_and_message_editing(self):
        import asyncio
        chat_id = 9933
        database.set_chat_report_full(chat_id, 0)  # test immediate incident message behaviour
        r1_id = database.add_resource(chat_id, "https://site-a.org", "Site A", "http")
        r2_id = database.add_resource(chat_id, "https://site-b.org", "Site B", "http")
        
        mock_bot = MagicMock()
        mock_bot.rpc.send_msg.return_value = 10001
        bot.dc_bot_instance = mock_bot
        bot.dc_accid = 1
        
        # 1. Site A goes DOWN -> incident created, send_msg called
        res_a = database.get_resources(chat_id)[0]
        asyncio.run(bot.handle_check_result(res_a, False, "500 - Server Error"))
        
        mock_bot.rpc.send_msg.assert_called_once()
        msg_text = mock_bot.rpc.send_msg.call_args[0][2].text
        self.assertIn("🚨 Incident #", msg_text)
        self.assertIn("Site A", msg_text)
        self.assertIn("· down ", msg_text)
        
        active_inc = database.get_active_incident(chat_id)
        self.assertIsNotNone(active_inc)
        self.assertEqual(active_inc["msg_id"], 10001)
        
        # 2. Site B goes DOWN -> existing incident message edited in-place
        mock_bot.rpc.send_msg.reset_mock()
        mock_bot.rpc.send_edit_request.reset_mock()
        
        res_b = database.get_resources(chat_id)[1]
        asyncio.run(bot.handle_check_result(res_b, False, "Connection refused"))
        
        mock_bot.rpc.send_msg.assert_not_called()
        mock_bot.rpc.send_edit_request.assert_called_once()
        edit_args = mock_bot.rpc.send_edit_request.call_args[0]
        self.assertEqual(edit_args[1], 10001)
        self.assertIn("Site A", edit_args[2])
        self.assertIn("Site B", edit_args[2])
        self.assertIn("2 / 2 monitors down", edit_args[2])
        
        # 3. Site A recovers -> message edited in-place showing partial recovery
        mock_bot.rpc.send_msg.reset_mock()
        mock_bot.rpc.send_edit_request.reset_mock()
        
        res_a_down = next(r for r in database.get_resources(chat_id) if r["id"] == r1_id)
        asyncio.run(bot.handle_check_result(res_a_down, True, "200 - OK"))
        
        mock_bot.rpc.send_msg.assert_not_called()
        mock_bot.rpc.send_edit_request.assert_called_once()
        edit_args = mock_bot.rpc.send_edit_request.call_args[0]
        self.assertEqual(edit_args[1], 10001)
        self.assertIn("· recovered ", edit_args[2])
        self.assertIn("1 / 2 monitors down", edit_args[2])
        
        # 4. Site B recovers -> all UP! Incident resolved, message edited to Resolved
        mock_bot.rpc.send_msg.reset_mock()
        mock_bot.rpc.send_edit_request.reset_mock()
        
        res_b_down = next(r for r in database.get_resources(chat_id) if r["id"] == r2_id)
        asyncio.run(bot.handle_check_result(res_b_down, True, "200 - OK"))
        
        mock_bot.rpc.send_msg.assert_not_called()
        mock_bot.rpc.send_edit_request.assert_called_once()
        edit_args = mock_bot.rpc.send_edit_request.call_args[0]
        self.assertEqual(edit_args[1], 10001)
        self.assertIn("✅ Incident #", edit_args[2])
        self.assertIn("resolved ·", edit_args[2])
        self.assertIn("All 2 monitors operational", edit_args[2])
        
        # Incident in DB should now be resolved
        self.assertIsNone(database.get_active_incident(chat_id))

    def test_events_command(self):
        chat_id = 9944
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = chat_id
        
        # When no incidents
        bot.events_command(mock_bot, 1, mock_event)
        msg_text = mock_bot.rpc.send_msg.call_args[0][2].text
        self.assertIn("No incidents recorded in this chat", msg_text)
        
        # When incidents exist
        inc1_id = database.create_incident(chat_id, int(time.time()) - 300)
        database.resolve_incident(inc1_id, int(time.time()), "Resolved")
        inc2_id = database.create_incident(chat_id, int(time.time()))
        
        mock_bot.rpc.send_msg.reset_mock()
        bot.events_command(mock_bot, 1, mock_event)
        msg_text = mock_bot.rpc.send_msg.call_args[0][2].text
        self.assertIn("Incident Log for this Chat", msg_text)
        self.assertIn(f"Incident #{inc1_id}", msg_text)
        self.assertIn(f"Incident #{inc2_id}", msg_text)
        self.assertIn("Ongoing", msg_text)
        self.assertIn("Resolved", msg_text)

    def test_history_command(self):
        chat_id = 9955
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = chat_id
        
        # 1. No payload -> guide & list of monitors
        mock_event.payload = ""
        r_id = database.add_resource(chat_id, "https://history-site.com", "History Site", "http")
        
        bot.history_command(mock_bot, 1, mock_event)
        msg_text = mock_bot.rpc.send_msg.call_args[0][2].text
        self.assertIn("Monitor Downtime History Guide", msg_text)
        self.assertIn(f"ID: {r_id}", msg_text)
        self.assertIn("History Site", msg_text)
        
        # 2. Invalid ID payload
        mock_event.payload = "abc"
        bot.history_command(mock_bot, 1, mock_event)
        msg_text = mock_bot.rpc.send_msg.call_args[0][2].text
        self.assertIn("Invalid monitor ID", msg_text)
        
        # 3. Nonexistent ID payload
        mock_event.payload = "99999"
        bot.history_command(mock_bot, 1, mock_event)
        msg_text = mock_bot.rpc.send_msg.call_args[0][2].text
        self.assertIn("not found in this chat", msg_text)
        
        # 4. Valid ID with downtime events
        database.update_resource_status(r_id, "down", 1, error_msg="HTTP 502 Bad Gateway")
        database.update_resource_status(r_id, "up", 0, error_msg="200 - OK")
        
        mock_event.payload = str(r_id)
        bot.history_command(mock_bot, 1, mock_event)
        msg_text = mock_bot.rpc.send_msg.call_args[0][2].text
        self.assertIn(f"Downtime History for ID {r_id}", msg_text)
        self.assertIn("Recorded Outages", msg_text)
        self.assertIn("HTTP 502 Bad Gateway", msg_text)

    def test_dashboard_ssl_and_incidents_html(self):
        now = int(time.time())
        resources = [
            {
                "id": 1,
                "name": "HTTPS Secure",
                "url": "https://secure.org",
                "type": "http",
                "status": "up",
                "last_checked": now,
                "ssl_expiry_date": now + 86400 * 45
            },
            {
                "id": 2,
                "name": "Ping Host",
                "url": "host.local",
                "type": "ping",
                "status": "up",
                "last_checked": now,
                "ssl_expiry_date": None
            }
        ]
        incidents = [
            {
                "id": 101,
                "status": "resolved",
                "started_at": now - 3600,
                "resolved_at": now - 1800,
                "summary": "Resolved"
            }
        ]
        # Link a downtime event for resource 1 to incident 101
        with database._lock:
            conn = sqlite3.connect(database.DB_PATH)
            conn.execute("INSERT INTO downtime_events (resource_id, went_down_at, went_up_at, error_msg, incident_id) VALUES (?, ?, ?, ?, ?)",
                         (1, now - 3600, now - 1800, "502 Bad Gateway", 101))
            conn.commit()
            conn.close()

        html_out = bot.get_dashboard_html("Test Chat", resources, 100.0, incidents)
        self.assertIn("SSL Cert", html_out)
        self.assertIn("45d left", html_out)
        self.assertIn("Recent Incidents", html_out)
        self.assertIn("Incident #101 — Resolved", html_out)
        self.assertIn("Affected Monitors:", html_out)
        self.assertIn("502 Bad Gateway", html_out)

    def test_stale_downtime_7d_notice_and_14d_warning(self):
        import asyncio
        import sqlite3
        now = int(time.time())
        chat_id = 4455
        database.get_or_create_chat_token(chat_id)
        r_id = database.add_resource(chat_id, "Stale App", "https://stale.org", "http", 60)

        # Mock bot instance & accid
        bot.dc_bot_instance = MagicMock()
        bot.dc_accid = 1

        with patch.object(bot, '_dc_send_msg_with_stats') as mock_send:
            # 1. 7 days downtime -> Notice sent, level updated to 7
            database.update_resource_status(r_id, "down", 10, "Connection refused")
            # Manually backdate last_changed
            with database._lock:
                conn = sqlite3.connect(database.DB_PATH)
                _backdate_outage(conn, r_id, now - 7 * 86400 - 100)
                conn.commit()
                conn.close()

            res = database.get_resource_by_id(r_id)
            asyncio.run(bot.check_stale_downtime_notifications(res, now))

            mock_send.assert_called_once()
            msg_text = mock_send.call_args[0][3].text
            self.assertIn("Downtime Notice (7 Days Unreachable)", msg_text)
            self.assertIn("Stale App", msg_text)
            self.assertIn(f"/remove {r_id}", msg_text)

            res_after_7d = database.get_resource_by_id(r_id)
            self.assertEqual(res_after_7d["stale_warning_level"], 7)

            # Running again without time advance -> no duplicate message
            mock_send.reset_mock()
            bot._stale_checked_at.clear()  # the hourly throttle would hide a duplicate; test the level logic
            asyncio.run(bot.check_stale_downtime_notifications(res_after_7d, now))
            mock_send.assert_not_called()
            asyncio.run(bot.check_stale_downtime_notifications(res_after_7d, now))  # throttled: not even read
            mock_send.assert_not_called()
            bot._stale_checked_at.clear()

            # 2. 14 days downtime -> Warning sent, level updated to 14
            with database._lock:
                conn = sqlite3.connect(database.DB_PATH)
                _backdate_outage(conn, r_id, now - 14 * 86400 - 100)
                conn.commit()
                conn.close()

            res = database.get_resource_by_id(r_id)
            asyncio.run(bot.check_stale_downtime_notifications(res, now))

            mock_send.assert_called_once()
            msg_text_14 = mock_send.call_args[0][3].text
            self.assertIn("Downtime Warning (14 Days Unreachable)", msg_text_14)
            self.assertIn("30 days", msg_text_14)

            res_after_14d = database.get_resource_by_id(r_id)
            self.assertEqual(res_after_14d["stale_warning_level"], 14)

    def test_stale_downtime_30d_auto_cleanup(self):
        import asyncio
        import sqlite3
        now = int(time.time())
        chat_id = 4466
        database.get_or_create_chat_token(chat_id)
        r_id = database.add_resource(chat_id, "Dead App", "https://dead.org", "http", 60)

        bot.dc_bot_instance = MagicMock()
        bot.dc_accid = 1

        with patch.object(bot, '_dc_send_msg_with_stats') as mock_send:
            database.update_resource_status(r_id, "down", 10, "Connection refused")
            with database._lock:
                conn = sqlite3.connect(database.DB_PATH)
                _backdate_outage(conn, r_id, now - 30 * 86400 - 100)
                conn.execute("UPDATE resources SET stale_warning_level = 14, stale_warning_at = ? WHERE id = ?",
                             (now - 4 * 86400, r_id))
                conn.commit()
                conn.close()

            res = database.get_resource_by_id(r_id)
            asyncio.run(bot.check_stale_downtime_notifications(res, now))

            mock_send.assert_called_once()
            msg_text_30 = mock_send.call_args[0][3].text
            self.assertIn("Auto-Cleanup (30 Days Unreachable)", msg_text_30)
            self.assertIn("Dead App", msg_text_30)

            # Resource should be deleted from database
            self.assertIsNone(database.get_resource_by_id(r_id))

    def test_stale_warning_level_reset_on_recovery(self):
        now = int(time.time())
        chat_id = 4477
        database.get_or_create_chat_token(chat_id)
        r_id = database.add_resource(chat_id, "Flaky App", "https://flaky.org", "http", 60)

        # Set down and level = 14
        database.update_resource_status(r_id, "down", 5, "Connection error")
        database.update_stale_warning_level(r_id, 14)
        self.assertEqual(database.get_resource_by_id(r_id)["stale_warning_level"], 14)

    def _stale_resource(self, chat_id, name, url, days_old):
        r_id = database.add_resource(chat_id, name, url, "http", 60)
        database.update_resource_status(r_id, "down", 10, "Name or service not known")
        conn = sqlite3.connect(database.DB_PATH)
        _backdate_outage(conn, r_id, int(time.time()) - days_old * 86400)
        conn.commit()
        conn.close()
        return r_id

    def test_effective_check_interval_backoff(self):
        now = 10_000_000
        f = bot.effective_check_interval
        self.assertEqual(f(60, "up", now - 40 * 86400, now), 60)        # only down targets slow down
        self.assertEqual(f(60, "down", None, now), 60)
        self.assertEqual(f(60, "down", now - 3600, now), 60)            # first day: as configured
        self.assertEqual(f(60, "down", now - 86400, now), 300)
        self.assertEqual(f(60, "down", now - 7 * 86400, now), 900)
        self.assertEqual(f(60, "down", now - 14 * 86400, now), 3600)
        self.assertEqual(f(60, "down", now - 30 * 86400, now), 86400)
        self.assertEqual(f(1800, "down", now - 86400, now), 1800)       # never faster than configured
        self.assertEqual(bot.format_every(300), "5 min")
        self.assertEqual(bot.format_every(3600), "1 h")
        self.assertEqual(bot.format_every(86400), "day")

    def test_slowdown_note(self):
        now = int(time.time())
        self.assertEqual(bot.slowdown_note({"status": "down", "interval": 60, "last_changed": now - 600}, now), "")
        self.assertIn("every 15 min", bot.slowdown_note({"status": "down", "interval": 60, "last_changed": now - 8 * 86400}, now))
        # incident rows carry the status as resource_status
        self.assertIn("every 5 min", bot.slowdown_note({"resource_status": "down", "interval": 60, "last_changed": now - 2 * 86400}, now))

    def test_stale_notice_survives_short_flap(self):
        """A dead target that answers for a few minutes is still stale: uptime counts, not continuity."""
        bot.dc_bot_instance = MagicMock()
        bot.dc_accid = 1
        now = int(time.time())
        r_id = self._stale_resource(4501, "Flappy", "https://flappy.example", 8)
        # up for 5 minutes yesterday, down again since
        conn = sqlite3.connect(database.DB_PATH)
        conn.execute("UPDATE downtime_events SET went_up_at = ? WHERE resource_id = ?", (now - 86400, r_id))
        conn.execute("INSERT INTO downtime_events (resource_id, went_down_at) VALUES (?, ?)", (r_id, now - 86400 + 300))
        conn.execute("UPDATE resources SET last_changed = ? WHERE id = ?", (now - 86400 + 300, r_id))
        conn.commit()
        conn.close()
        with patch.object(bot, '_dc_send_msg_with_stats') as mock_send:
            asyncio.run(bot.check_stale_downtime_notifications(database.get_resource_by_id(r_id), now))
            mock_send.assert_called_once()
            self.assertIn("7 Days Unreachable", mock_send.call_args[0][3].text)

    def test_stale_not_sent_with_real_uptime(self):
        bot.dc_bot_instance = MagicMock()
        bot.dc_accid = 1
        now = int(time.time())
        r_id = self._stale_resource(4502, "Mostly fine", "https://fine.example", 8)
        conn = sqlite3.connect(database.DB_PATH)
        # it was up for 3 days in the middle of the week
        conn.execute("UPDATE downtime_events SET went_up_at = ? WHERE resource_id = ?", (now - 5 * 86400, r_id))
        conn.execute("INSERT INTO downtime_events (resource_id, went_down_at) VALUES (?, ?)", (r_id, now - 2 * 86400))
        conn.commit()
        conn.close()
        with patch.object(bot, '_dc_send_msg_with_stats') as mock_send:
            asyncio.run(bot.check_stale_downtime_notifications(database.get_resource_by_id(r_id), now))
            mock_send.assert_not_called()

    def test_cleanup_waits_for_warning_and_grace(self):
        """Down 31 days but never warned (e.g. right after an upgrade): warn first, remove days later."""
        bot.dc_bot_instance = MagicMock()
        bot.dc_accid = 1
        now = int(time.time())
        r_id = self._stale_resource(4503, "Gone", "https://gone.example", 31)
        with patch.object(bot, '_dc_send_msg_with_stats') as mock_send:
            asyncio.run(bot.check_stale_downtime_notifications(database.get_resource_by_id(r_id), now))
            self.assertIn("14 Days Unreachable", mock_send.call_args[0][3].text)
            self.assertIsNotNone(database.get_resource_by_id(r_id))
            mock_send.reset_mock()
            # next check right away: still within the grace period
            asyncio.run(bot.check_stale_downtime_notifications(database.get_resource_by_id(r_id), now))
            mock_send.assert_not_called()
            self.assertIsNotNone(database.get_resource_by_id(r_id))
            # 3 days later: removed
            later = now + bot.STALE_CLEANUP_GRACE + 10
            asyncio.run(bot.check_stale_downtime_notifications(database.get_resource_by_id(r_id), later))
            self.assertIn("Auto-Cleanup", mock_send.call_args[0][3].text)
            self.assertIsNone(database.get_resource_by_id(r_id))

    def test_stale_level_kept_on_short_up_reset_after_day(self):
        r_id = self._stale_resource(4504, "Flip", "https://flip.example", 15)
        database.update_stale_warning_level(r_id, 14)
        database.update_resource_status(r_id, "up", 0)       # goes up: level stays
        database.update_resource_status(r_id, "up", 0)
        self.assertEqual(database.get_resource_by_id(r_id)["stale_warning_level"], 14)
        conn = sqlite3.connect(database.DB_PATH)
        conn.execute("UPDATE resources SET last_changed = ? WHERE id = ?", (int(time.time()) - 86400 - 10, r_id))
        conn.commit()
        conn.close()
        database.update_resource_status(r_id, "up", 0)       # up for a day: starts over
        res = database.get_resource_by_id(r_id)
        self.assertEqual(res["stale_warning_level"], 0)
        self.assertIsNone(res["stale_warning_at"])

    def test_probe_target_down_since(self):
        database.save_probe_targets_batch([{"url": "https://peer-target.example", "type": "http"}], source_peer="p@x.org")
        get = lambda: [t for t in database.get_active_probe_targets() if t["url"] == "https://peer-target.example"][0]
        database.update_probe_target_result("https://peer-target.example", "down", None, "NXDOMAIN")
        first = get()["down_since"]
        self.assertIsNotNone(first)
        conn = sqlite3.connect(database.DB_PATH)
        conn.execute("UPDATE probe_targets SET down_since = ? WHERE url = ?", (first - 5 * 86400, "https://peer-target.example"))
        conn.commit()
        conn.close()
        database.update_probe_target_result("https://peer-target.example", "down", None, "NXDOMAIN")
        self.assertEqual(get()["down_since"], first - 5 * 86400)   # kept while still down
        database.update_probe_target_result("https://peer-target.example", "up", 50, None)
        self.assertIsNone(get()["down_since"])

    def test_incident_resolves_when_failing_monitor_removed(self):
        import asyncio
        chat_id = 8822
        database.get_or_create_chat_token(chat_id)
        r1 = database.add_resource(chat_id, "https://good.org", "Good App", "http", 60)
        r2 = database.add_resource(chat_id, "https://bad.org", "Bad App", "http", 60)

        database.update_resource_status(r1, "up", 0)
        database.update_resource_status(r2, "down", 3, "HTTP 500")

        bot.dc_bot_instance = MagicMock()
        bot.dc_accid = 1

        # Sync -> active incident created
        asyncio.run(bot.sync_chat_incident_state(chat_id))
        inc = database.get_active_incident(chat_id)
        self.assertIsNotNone(inc)
        database.update_incident_msg_id(inc["id"], 77001)

        # Now user removes Bad App
        event = MagicMock()
        event.msg.chat_id = chat_id
        event.payload = str(r2)
        with patch.object(bot, '_dc_send_msg_with_stats'):
            bot.remove_command(bot.dc_bot_instance, bot.dc_accid, event)

        # Sync state
        asyncio.run(bot.sync_chat_incident_state(chat_id))

        # Incident should now be resolved!
        self.assertIsNone(database.get_active_incident(chat_id))
        resolved_inc = database.get_incident_by_id(chat_id, inc["id"])
        self.assertEqual(resolved_inc["status"], "resolved")
        bot.dc_bot_instance.rpc.send_edit_request.assert_called_with(
            1, 77001, unittest.mock.ANY
        )
        edited_text = bot.dc_bot_instance.rpc.send_edit_request.call_args[0][2]
        self.assertIn("resolved ·", edited_text)
        self.assertIn("All 1 monitors operational", edited_text)
        self.assertNotIn("Good App", edited_text)

    def test_incident_resolves_when_all_monitors_removed(self):
        import asyncio
        chat_id = 8833
        database.get_or_create_chat_token(chat_id)
        r1 = database.add_resource(chat_id, "https://onlybad.org", "Only Bad App", "http", 60)
        database.update_resource_status(r1, "down", 3, "HTTP 500")

        bot.dc_bot_instance = MagicMock()
        bot.dc_bot_instance.rpc.send_msg.return_value = 10001
        bot.dc_accid = 1

        asyncio.run(bot.sync_chat_incident_state(chat_id))
        inc = database.get_active_incident(chat_id)
        self.assertIsNotNone(inc)
        database.update_incident_msg_id(inc["id"], 77002)

        # Remove the only resource and re-sync
        database.delete_resource(chat_id, r1)
        asyncio.run(bot.sync_chat_incident_state(chat_id))

        self.assertIsNone(database.get_active_incident(chat_id))
        resolved_inc = database.get_incident_by_id(chat_id, inc["id"])
        self.assertEqual(resolved_inc["status"], "resolved")

    def test_audit_and_auto_close_stale_active_incidents(self):
        import asyncio
        chat_id_1 = 8844
        chat_id_2 = 8855
        database.get_or_create_chat_token(chat_id_1)
        database.get_or_create_chat_token(chat_id_2)

        # Chat 1: Had an old active incident in DB, but its resource is currently UP
        r1 = database.add_resource(chat_id_1, "https://healed.org", "Healed App", "http", 60)
        database.update_resource_status(r1, "up", 0)
        inc1_id = database.create_incident(chat_id_1, int(time.time()) - 3600)
        database.update_incident_msg_id(inc1_id, 77003)

        # Chat 2: Has an active incident and resource is still DOWN
        r2 = database.add_resource(chat_id_2, "https://failing.org", "Failing App", "http", 60)
        database.update_resource_status(r2, "down", 5, "Connection refused")
        inc2 = database.get_active_incident(chat_id_2)
        inc2_id = inc2["id"]
        database.update_incident_msg_id(inc2_id, 77004)

        active_incidents = database.get_all_active_incidents()
        self.assertEqual(len(active_incidents), 2)

        bot.dc_bot_instance = MagicMock()
        bot.dc_accid = 1

        # Simulate periodic scheduler audit
        for inc in active_incidents:
            asyncio.run(bot.sync_chat_incident_state(inc["dc_chat_id"]))

        # Chat 1 incident must be automatically self-healed and resolved!
        self.assertIsNone(database.get_active_incident(chat_id_1))
        inc1 = database.get_incident_by_id(chat_id_1, inc1_id)
        self.assertEqual(inc1["status"], "resolved")

        # Chat 2 incident must remain ongoing
        inc2 = database.get_active_incident(chat_id_2)
        self.assertIsNotNone(inc2)
        self.assertEqual(inc2["id"], inc2_id)

    def test_get_incident_update_interval(self):
        # First day: duration refreshed every 5 minutes (each edit is a mail to the chat;
        # status changes are edited in right away regardless)
        self.assertEqual(bot.get_incident_update_interval(0), 300)
        self.assertEqual(bot.get_incident_update_interval(3600), 300)
        self.assertEqual(bot.get_incident_update_interval(86399), 300)
        # > 24 hours: 3600s (1 hour)
        self.assertEqual(bot.get_incident_update_interval(86400), 3600)
        self.assertEqual(bot.get_incident_update_interval(86400 * 7), 3600)

    def test_incident_edit_rate_limiting_and_immediate_state_change(self):
        import asyncio
        chat_id = 9988
        database.set_chat_report_full(chat_id, 0)  # test immediate incident message behaviour
        database.get_or_create_chat_token(chat_id)
        r1 = database.add_resource(chat_id, "https://throttled.org", "Throttled App", "http", 60)
        database.update_resource_status(r1, "down", 3, "HTTP 500")

        bot.dc_bot_instance = MagicMock()
        bot.dc_bot_instance.rpc.send_msg.return_value = 55001
        bot.dc_accid = 1
        bot._incident_last_edit_state.clear()

        # 1. First sync -> sends new message and records last_edit_state
        asyncio.run(bot.sync_chat_incident_state(chat_id, force_update=False))
        inc = database.get_active_incident(chat_id)
        self.assertIsNotNone(inc)
        database.update_incident_msg_id(inc["id"], 55001)
        self.assertIn(inc["id"], bot._incident_last_edit_state)

        # 2. Immediate re-sync with NO state change -> throttled, no edit call!
        bot.dc_bot_instance.rpc.send_edit_request.reset_mock()
        asyncio.run(bot.sync_chat_incident_state(chat_id, force_update=False))
        bot.dc_bot_instance.rpc.send_edit_request.assert_not_called()

        # 3. 20 seconds later: only the duration changed, still within the 5-minute interval -> no edit
        last_t, sig = bot._incident_last_edit_state[inc["id"]]
        bot._incident_last_edit_state[inc["id"]] = (last_t - 20, sig)
        asyncio.run(bot.sync_chat_incident_state(chat_id, force_update=False))
        bot.dc_bot_instance.rpc.send_edit_request.assert_not_called()

        # 3b. 5 minutes later the duration is refreshed
        bot._incident_last_edit_state[inc["id"]] = (last_t - 301, sig)
        asyncio.run(bot.sync_chat_incident_state(chat_id, force_update=False))
        bot.dc_bot_instance.rpc.send_edit_request.assert_called_once()

        # 4. Immediate state change (another resource added and failed) -> force_update/sig changed -> immediate edit!
        bot.dc_bot_instance.rpc.send_edit_request.reset_mock()
        r2 = database.add_resource(chat_id, "https://second.org", "Second App", "http", 60)
        database.update_resource_status(r2, "down", 1, "Connection refused")

        asyncio.run(bot.sync_chat_incident_state(chat_id, force_update=False))
        bot.dc_bot_instance.rpc.send_edit_request.assert_called_once()

    def test_incident_resolved_message_only_shows_affected_monitors(self):
        import asyncio
        chat_id = 9991
        database.get_or_create_chat_token(chat_id)
        
        # 3 resources in chat: 1 failing and 2 healthy
        r1 = database.add_resource(chat_id, "https://affected.org", "Affected Site", "http", 60)
        r2 = database.add_resource(chat_id, "https://healthy1.org", "Healthy Site 1", "http", 60)
        r3 = database.add_resource(chat_id, "https://healthy2.org", "Healthy Site 2", "http", 60)
        
        database.update_resource_status(r2, "up", 0)
        database.update_resource_status(r3, "up", 0)
        
        # Site 1 goes down -> incident starts
        database.update_resource_status(r1, "down", 3, "HTTP 500")
        inc = database.get_active_incident(chat_id)
        inc_id = inc["id"]
        database.update_incident_msg_id(inc_id, 88801)
        
        bot.dc_bot_instance = MagicMock()
        bot.dc_accid = 1
        
        # Site 1 recovers -> all UP, incident resolves
        database.update_resource_status(r1, "up", 0)
        
        asyncio.run(bot.sync_chat_incident_state(chat_id))
        
        bot.dc_bot_instance.rpc.send_edit_request.assert_called_once()
        edited_text = bot.dc_bot_instance.rpc.send_edit_request.call_args[0][2]
        
        self.assertIn("All 3 monitors operational", edited_text)
        self.assertIn(f"🟢 #{r1} Affected Site (HTTP) · 30d", edited_text)
        self.assertIn("Affected Site", edited_text)
        # Healthy sites that never went down MUST NOT be listed in the recovered breakdown
        self.assertNotIn("Healthy Site 1", edited_text)
        self.assertNotIn("Healthy Site 2", edited_text)

    def test_incident_split_after_one_hour_gap(self):
        import asyncio
        chat_id = 9992
        database.set_chat_report_full(chat_id, 0)  # test immediate incident message behaviour
        database.get_or_create_chat_token(chat_id)

        r1_id = database.add_resource(chat_id, "https://site-a.org", "Site A", "http")
        r2_id = database.add_resource(chat_id, "https://site-b.org", "Site B", "http")

        mock_bot = MagicMock()
        mock_bot.rpc.send_msg.side_effect = [20001, 20002]
        bot.dc_bot_instance = mock_bot
        bot.dc_accid = 1

        t0 = 1000000

        # 1. Site A goes DOWN at t0 -> Incident #1 created with msg_id 20001
        with patch('time.time', return_value=t0):
            res_a = database.get_resources(chat_id)[0]
            asyncio.run(bot.handle_check_result(res_a, False, "500 - Server Error"))

        self.assertEqual(mock_bot.rpc.send_msg.call_count, 1)
        active_incs = database.get_active_incidents_for_chat(chat_id)
        self.assertEqual(len(active_incs), 1)
        inc1_id = active_incs[0]["id"]
        self.assertEqual(active_incs[0]["msg_id"], 20001)

        # 2. Site B goes DOWN at t0 + 4000s (> 1 hour gap) -> Incident #2 created with msg_id 20002!
        t1 = t0 + 4000
        with patch('time.time', return_value=t1):
            res_b = database.get_resources(chat_id)[1]
            asyncio.run(bot.handle_check_result(res_b, False, "Connection refused"))

        self.assertEqual(mock_bot.rpc.send_msg.call_count, 2)
        active_incs = database.get_active_incidents_for_chat(chat_id)
        self.assertEqual(len(active_incs), 2)
        inc2_id = active_incs[1]["id"]
        self.assertEqual(active_incs[1]["msg_id"], 20002)

        # 3. Site B recovers at t1 + 300s -> Incident #2 resolves, Incident #1 remains active
        t2 = t1 + 300
        mock_bot.rpc.send_edit_request.reset_mock()
        with patch('time.time', return_value=t2):
            res_b_down = next(r for r in database.get_resources(chat_id) if r["id"] == r2_id)
            asyncio.run(bot.handle_check_result(res_b_down, True, "200 - OK"))

        resolved_calls = [c for c in mock_bot.rpc.send_edit_request.call_args_list if c[0][1] == 20002]
        self.assertEqual(len(resolved_calls), 1)
        self.assertIn(f"Incident #{inc2_id}", resolved_calls[0][0][2])
        self.assertIn("resolved ·", resolved_calls[0][0][2])
        self.assertIn("Site B", resolved_calls[0][0][2])

        # Verify only Incident #1 is still active
        active_incs = database.get_active_incidents_for_chat(chat_id)
        self.assertEqual(len(active_incs), 1)
        self.assertEqual(active_incs[0]["id"], inc1_id)

        # 4. Site A recovers at t2 + 500s -> Incident #1 resolves
        t3 = t2 + 500
        mock_bot.rpc.send_edit_request.reset_mock()
        with patch('time.time', return_value=t3):
            res_a_down = next(r for r in database.get_resources(chat_id) if r["id"] == r1_id)
            asyncio.run(bot.handle_check_result(res_a_down, True, "200 - OK"))

        resolved_calls = [c for c in mock_bot.rpc.send_edit_request.call_args_list if c[0][1] == 20001]
        self.assertEqual(len(resolved_calls), 1)
        self.assertIn(f"Incident #{inc1_id}", resolved_calls[0][0][2])
        self.assertIn("resolved ·", resolved_calls[0][0][2])
        self.assertIn("Site A", resolved_calls[0][0][2])

        # Both incidents resolved
        active_incs = database.get_active_incidents_for_chat(chat_id)
        self.assertEqual(len(active_incs), 0)

    def test_database_migration_from_legacy_schema(self):
        import tempfile
        import sqlite3
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tf:
            legacy_db_path = tf.name

        try:
            # Create old schema table without incident_id column
            conn = sqlite3.connect(legacy_db_path)
            cur = conn.cursor()
            cur.execute('''
                CREATE TABLE downtime_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    resource_id INTEGER,
                    went_down_at INTEGER,
                    went_up_at INTEGER,
                    error_msg TEXT
                )
            ''')
            conn.commit()
            conn.close()

            # Now run init_db pointing to this legacy db
            with patch('database.DB_PATH', legacy_db_path):
                database.init_db()

            # Verify incident_id column was added successfully
            conn = sqlite3.connect(legacy_db_path)
            cur = conn.cursor()
            cur.execute("PRAGMA table_info(downtime_events)")
            columns = [r[1] for r in cur.fetchall()]
            self.assertIn("incident_id", columns)
            conn.close()
        finally:
            if os.path.exists(legacy_db_path):
                os.remove(legacy_db_path)

    def test_incident_reopened_on_service_flapping_within_one_hour(self):
        import asyncio
        chat_id = 9993
        database.set_chat_report_full(chat_id, 0)  # test immediate incident message behaviour
        database.get_or_create_chat_token(chat_id)
        r_id = database.add_resource(chat_id, "https://flapping-site.org", "Flapping Site", "http")

        mock_bot = MagicMock()
        mock_bot.rpc.send_msg.return_value = 30001
        bot.dc_bot_instance = mock_bot
        bot.dc_accid = 1

        t0 = 1000000

        # 1. Goes DOWN at t0 -> Incident #1 created with send_msg
        with patch('time.time', return_value=t0):
            res = database.get_resources(chat_id)[0]
            asyncio.run(bot.handle_check_result(res, False, "502 - Bad Gateway"))

        mock_bot.rpc.send_msg.assert_called_once()
        active_incs = database.get_active_incidents_for_chat(chat_id)
        self.assertEqual(len(active_incs), 1)
        inc1_id = active_incs[0]["id"]
        self.assertEqual(active_incs[0]["msg_id"], 30001)

        # 2. Recovers at t0 + 300s -> Incident #1 resolves with send_edit_request
        t1 = t0 + 300
        mock_bot.rpc.send_msg.reset_mock()
        mock_bot.rpc.send_edit_request.reset_mock()
        with patch('time.time', return_value=t1):
            res_down = database.get_resources(chat_id)[0]
            asyncio.run(bot.handle_check_result(res_down, True, "200 - OK"))

        mock_bot.rpc.send_msg.assert_not_called()
        mock_bot.rpc.send_edit_request.assert_called_once()
        edit_args = mock_bot.rpc.send_edit_request.call_args[0]
        self.assertEqual(edit_args[1], 30001)
        self.assertIn("resolved ·", edit_args[2])
        self.assertEqual(len(database.get_active_incidents_for_chat(chat_id)), 0)

        # 3. Flaps DOWN again at t1 + 300s (T = t0 + 600s, < 1 hour) -> Reopens Incident #1!
        t2 = t1 + 300
        mock_bot.rpc.send_msg.reset_mock()
        mock_bot.rpc.send_edit_request.reset_mock()
        with patch('time.time', return_value=t2):
            res_up = database.get_resources(chat_id)[0]
            asyncio.run(bot.handle_check_result(res_up, False, "Connection timed out"))

        # MUST NOT send a new message
        mock_bot.rpc.send_msg.assert_not_called()
        # MUST edit existing message back to Ongoing
        mock_bot.rpc.send_edit_request.assert_called_once()
        edit_args = mock_bot.rpc.send_edit_request.call_args[0]
        self.assertEqual(edit_args[1], 30001)
        self.assertIn(f"Incident #{inc1_id}", edit_args[2])
        self.assertIn("Ongoing", edit_args[2])
        self.assertIn("Flapping Site", edit_args[2])

        # Active incidents in DB should now show Incident #1 active again
        active_incs = database.get_active_incidents_for_chat(chat_id)
        self.assertEqual(len(active_incs), 1)
        self.assertEqual(active_incs[0]["id"], inc1_id)
        self.assertEqual(active_incs[0]["status"], "ongoing")

        # 4. Finally recovers at t2 + 300s (T = t0 + 900s) -> Resolves again
        t3 = t2 + 300
        mock_bot.rpc.send_msg.reset_mock()
        mock_bot.rpc.send_edit_request.reset_mock()
        with patch('time.time', return_value=t3):
            res_down2 = database.get_resources(chat_id)[0]
            asyncio.run(bot.handle_check_result(res_down2, True, "200 - OK"))

        mock_bot.rpc.send_msg.assert_not_called()
        mock_bot.rpc.send_edit_request.assert_called_once()
        edit_args = mock_bot.rpc.send_edit_request.call_args[0]
        self.assertEqual(edit_args[1], 30001)
        self.assertIn(f"Incident #{inc1_id}", edit_args[2])
        self.assertIn("resolved ·", edit_args[2])
        self.assertEqual(len(database.get_active_incidents_for_chat(chat_id)), 0)

    def test_delete_by_numeric_id(self):
        chat_id = 9994
        database.get_or_create_chat_token(chat_id)
        r_id = database.add_resource(chat_id, "https://delete-id.org", "Delete ID Site", "http")

        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = chat_id
        mock_event.msg.quote = None
        mock_event.payload = str(r_id)

        bot.remove_command(mock_bot, 1, mock_event)
        mock_bot.rpc.send_msg.assert_called_once()
        sent_text = mock_bot.rpc.send_msg.call_args[0][2].text
        self.assertIn("Removed monitor", sent_text)
        self.assertIn("Delete ID Site", sent_text)
        self.assertEqual(len(database.get_resources(chat_id)), 0)

    def test_delete_by_url_target(self):
        chat_id = 9995
        database.get_or_create_chat_token(chat_id)
        database.add_resource(chat_id, "https://delete-url.org/api", "Delete URL Site", "http")

        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = chat_id
        mock_event.msg.quote = None
        mock_event.payload = "https://delete-url.org/api"

        bot.remove_command(mock_bot, 1, mock_event)
        mock_bot.rpc.send_msg.assert_called_once()
        sent_text = mock_bot.rpc.send_msg.call_args[0][2].text
        self.assertIn("Removed monitor", sent_text)
        self.assertIn("Delete URL Site", sent_text)
        self.assertEqual(len(database.get_resources(chat_id)), 0)

    def test_delete_by_quote_incident_msg_id(self):
        import asyncio
        chat_id = 9996
        database.set_chat_report_full(chat_id, 0)  # test immediate incident message behaviour
        database.get_or_create_chat_token(chat_id)
        r_id = database.add_resource(chat_id, "https://quote-inc.org", "Quote Inc Site", "http")

        # 1. Trigger incident -> msg_id = 40001
        mock_bot = MagicMock()
        mock_bot.rpc.send_msg.return_value = 40001
        bot.dc_bot_instance = mock_bot
        bot.dc_accid = 1

        res = database.get_resources(chat_id)[0]
        asyncio.run(bot.handle_check_result(res, False, "503 - Service Unavailable"))

        active_incs = database.get_active_incidents_for_chat(chat_id)
        self.assertEqual(len(active_incs), 1)
        self.assertEqual(active_incs[0]["msg_id"], 40001)

        # 2. User sends /delete replying to message 40001
        mock_bot.rpc.send_msg.reset_mock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = chat_id
        mock_event.msg.quote = {"message_id": 40001, "text": "🚨 Incident #1 — Ongoing\n• https://quote-inc.org"}
        mock_event.payload = ""

        bot.remove_command(mock_bot, 1, mock_event)
        mock_bot.rpc.send_msg.assert_called_once()
        sent_text = mock_bot.rpc.send_msg.call_args[0][2].text
        self.assertIn("Removed monitor", sent_text)
        self.assertIn("Quote Inc Site", sent_text)
        self.assertEqual(len(database.get_resources(chat_id)), 0)

    def test_delete_by_quote_text_url_matching(self):
        chat_id = 9997
        database.get_or_create_chat_token(chat_id)
        database.add_resource(chat_id, "https://quote-text.org", "Quote Text Site", "http")

        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = chat_id
        mock_event.msg.quote = {"text": "Notice: https://quote-text.org has been unreachable for 7 days."}
        mock_event.payload = ""

        bot.remove_command(mock_bot, 1, mock_event)
        mock_bot.rpc.send_msg.assert_called_once()
        sent_text = mock_bot.rpc.send_msg.call_args[0][2].text
        self.assertIn("Removed monitor", sent_text)
        self.assertIn("Quote Text Site", sent_text)
        self.assertEqual(len(database.get_resources(chat_id)), 0)

    def test_delete_by_quote_unrelated_message_silently_ignored(self):
        chat_id = 9998
        database.get_or_create_chat_token(chat_id)
        database.add_resource(chat_id, "https://my-own-site.org", "My Site", "http")

        # Quoting a message from another bot in the chat (unrelated URL)
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = chat_id
        mock_event.msg.quote = {"message_id": 77777, "text": "Alert from Other Bot: https://other-bot-server.org"}
        mock_event.payload = ""

        bot.remove_command(mock_bot, 1, mock_event)
        # Must NOT send any message (silent ignore to allow the other bot to respond)
        mock_bot.rpc.send_msg.assert_not_called()
        # Must NOT delete this bot's monitor
        self.assertEqual(len(database.get_resources(chat_id)), 1)

    def test_delete_no_args_no_quote_shows_usage(self):
        chat_id = 9999
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = chat_id
        mock_event.msg.quote = None
        mock_event.payload = ""

        bot.remove_command(mock_bot, 1, mock_event)
        mock_bot.rpc.send_msg.assert_called_once()
        sent_text = mock_bot.rpc.send_msg.call_args[0][2].text
        self.assertIn("Usage:", sent_text)
        self.assertIn("Reply `/delete`", sent_text)

    def test_add_with_keyword_and_keyword_command(self):
        chat_id = 9911
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = chat_id
        mock_event.payload = 'https://api.mytest.com "API Service" "status:ok"'

        bot.add_command(mock_bot, 1, mock_event)
        mock_bot.rpc.send_msg.assert_called_once()
        sent_text = mock_bot.rpc.send_msg.call_args[0][2].text
        self.assertIn("Added monitor", sent_text)
        self.assertIn("Expected Keyword: `status:ok`", sent_text)

        resources = database.get_resources(chat_id)
        self.assertEqual(len(resources), 1)
        res = resources[0]
        self.assertEqual(res["expected_keyword"], "status:ok")

        # Update keyword via /keyword command
        mock_bot.rpc.send_msg.reset_mock()
        mock_event.payload = f'{res["id"]} "health:green"'
        bot.keyword_command(mock_bot, 1, mock_event)
        mock_bot.rpc.send_msg.assert_called_once()
        self.assertIn("Set expected keyword", mock_bot.rpc.send_msg.call_args[0][2].text)
        self.assertEqual(database.get_resource_by_id(res["id"])["expected_keyword"], "health:green")

        # Clear keyword via /keyword <id> none
        mock_bot.rpc.send_msg.reset_mock()
        mock_event.payload = f'{res["id"]} none'
        bot.keyword_command(mock_bot, 1, mock_event)
        mock_bot.rpc.send_msg.assert_called_once()
        self.assertIn("Cleared expected keyword", mock_bot.rpc.send_msg.call_args[0][2].text)
        self.assertIsNone(database.get_resource_by_id(res["id"])["expected_keyword"])

    def test_pause_and_resume_commands_and_maintenance_suppression(self):
        chat_id = 9912
        res_id = database.add_resource(chat_id, "https://maint-test.org", "Maint Site", "http")

        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = chat_id
        mock_event.msg.quote = None

        # 1. /pause 1 30m
        mock_event.payload = f"{res_id} 30m"
        bot.pause_command(mock_bot, 1, mock_event)
        mock_bot.rpc.send_msg.assert_called_once()
        sent_text = mock_bot.rpc.send_msg.call_args[0][2].text
        self.assertIn("Maintenance Mode Enabled", sent_text)
        self.assertIn("Maint Site", sent_text)

        res = database.get_resource_by_id(res_id)
        now = int(time.time())
        self.assertGreater(res["maintenance_until"], now + 1700)

        # 2. Check result failure during maintenance should NOT trigger incident
        asyncio.run(bot.handle_check_result(res, False, "500 - Internal Error"))
        incidents = database.get_active_incidents_for_chat(chat_id)
        self.assertEqual(len(incidents), 0)

        # 3. /resume 1
        mock_bot.rpc.send_msg.reset_mock()
        mock_event.payload = str(res_id)
        bot.resume_command(mock_bot, 1, mock_event)
        mock_bot.rpc.send_msg.assert_called_once()
        self.assertIn("Resumed Monitoring", mock_bot.rpc.send_msg.call_args[0][2].text)
        res = database.get_resource_by_id(res_id)
        self.assertEqual(res["maintenance_until"], 0)

    def test_pause_by_quote_reply(self):
        chat_id = 9913
        res_id = database.add_resource(chat_id, "https://pause-quote.org", "Pause Quote Site", "http")

        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = chat_id
        mock_event.msg.quote = {"text": "Alert: https://pause-quote.org is down!"}
        mock_event.payload = "2h"

        bot.pause_command(mock_bot, 1, mock_event)
        mock_bot.rpc.send_msg.assert_called_once()
        sent_text = mock_bot.rpc.send_msg.call_args[0][2].text
        self.assertIn("Maintenance Mode Enabled", sent_text)
        self.assertIn("Pause Quote Site", sent_text)

        res = database.get_resource_by_id(res_id)
        now = int(time.time())
        self.assertGreater(res["maintenance_until"], now + 7100)

    def test_latency_tracking_in_database(self):
        chat_id = 9914
        res_id = database.add_resource(chat_id, "https://latency-test.org", "Latency Site", "http")

        database.update_resource_latency(res_id, 145)
        res = database.get_resource_by_id(res_id)
        self.assertEqual(res["last_latency_ms"], 145)

        # Verify /list formatting includes latency
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = chat_id
        bot.list_command(mock_bot, 1, mock_event)
        mock_bot.rpc.send_msg.assert_called_once()
        list_text = mock_bot.rpc.send_msg.call_args[0][2].text
        self.assertIn("⚡ `145ms`", list_text)

    def test_run_single_check_keyword_assertion(self):
        # 1. Matching keyword -> UP
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.headers = {"Content-Type": "text/html; charset=utf-8"}
        mock_resp.content.read = unittest.mock.AsyncMock(return_value=b"<html><body>Welcome to My Site</body></html>")

        class MockSessionContext:
            async def __aenter__(self):
                return self
            async def __aexit__(self, exc_type, exc_val, exc_tb):
                pass
            def get(self, url, allow_redirects=True):
                class MockGetContext:
                    async def __aenter__(self):
                        return mock_resp
                    async def __aexit__(self, exc_type, exc_val, exc_tb):
                        pass
                return MockGetContext()

        with patch('aiohttp.ClientSession', return_value=MockSessionContext()):
            res = {"type": "http", "url": "https://test-kw.org", "expected_keyword": "Welcome to My Site"}
            is_up, details, lat = asyncio.run(bot.run_single_check(res))
            self.assertTrue(is_up)
            self.assertEqual(details, "200 - OK")
            self.assertIsNotNone(lat)

            # 2. Missing keyword -> DOWN with details
            res["expected_keyword"] = "NonExistentString"
            is_up, details, lat = asyncio.run(bot.run_single_check(res))
            self.assertFalse(is_up)
            self.assertEqual(details, '200 OK (Missing keyword: "NonExistentString"; '
                                      'got: "<html><body>Welcome to My Site</body></html>")')

    def _check_keyword_body(self, body, keyword="16 EF 76…", status=200, read_error=None):
        response = MagicMock(status=status, headers={"Content-Type": "text/html; charset=utf-8"})
        response.content.read = AsyncMock(return_value=body, side_effect=read_error)
        session = MagicMock(closed=False)
        session.get.return_value.__aenter__.return_value = response
        resource = {"type": "http", "url": "https://test-kw.org", "expected_keyword": keyword}
        result = asyncio.run(bot.run_single_check(resource, session=session))
        if status == 200:
            response.content.read.assert_awaited_once_with(131072)
        else:
            response.content.read.assert_not_awaited()
        return result

    def test_keyword_miss_shows_html_as_text_on_status_page_and_notices(self):
        is_up, error, latency = self._check_keyword_body(b"<!doctype html><title>Access\x00\r\n\tdenied</title>")
        self.assertFalse(is_up)
        self.assertEqual(error, '200 OK (Missing keyword: "16 EF 76…"; '
                                'got: "<!doctype html><title>Access denied</title>")')
        votes = bot.build_votes("Local", is_up, latency, error, [{"node_name": "Remote", "status": "up"}])
        rid = database.add_resource(100, "https://test-kw.org", "Keyword monitor", "http")
        database.update_resource_status(rid, "up", 0)
        database.update_resource_alert_state(rid, "degraded", json.dumps(votes))
        resources = database.get_resources(100)
        page = bot.get_dashboard_html("Test Chat", resources, 100.0)
        self.assertIn('got: &quot;&lt;!doctype html&gt;&lt;title&gt;Access denied&lt;/title&gt;&quot;', page)
        self.assertNotIn("<title>Access denied</title>", page)
        self.assertIn(error, bot.format_degraded_notice([("start", resources[0], votes, 0)]))
        self.assertIn(error, bot.format_incident_message(1, int(time.time()), resources))
        self.assertEqual(bot.build_status_state(100)["monitors"][0]["nodes"][0]["error"], error)

    def test_keyword_miss_truncates_keyword_before_body(self):
        is_up, error, latency = self._check_keyword_body(b"A" * 131072, keyword="K" * 200)
        self.assertFalse(is_up)
        self.assertEqual(len(error), 200)
        self.assertTrue(error.endswith('…"; got: "' + "A" * 79 + '…")'))
        self.assertEqual(bot._vote_entry("Local", "down", latency, error)["error"], error)
        self.assertEqual(bot.short_vote_error(error), error)

    def test_keyword_miss_handles_invalid_utf8_and_a_multibyte_cut(self):
        body = b"start\xff " + ("🙂" * 79).encode()
        is_up, error, _ = self._check_keyword_body(body)
        self.assertFalse(is_up)
        self.assertTrue(error.endswith('got: "start� ' + "🙂" * 72 + '…")'))

    def test_keyword_miss_reports_binary_byte_count(self):
        is_up, error, _ = self._check_keyword_body(bytes(range(256)) * 16)
        self.assertFalse(is_up)
        self.assertTrue(error.endswith("got: <binary 4096 bytes>)"))

    def test_keyword_miss_redacts_before_truncating(self):
        body = b"https://user:" + b"credential" * 10 + b"@site.org/?x=1&amp;access_token=private&v=2"
        is_up, error, _ = self._check_keyword_body(body)
        self.assertFalse(is_up)
        self.assertTrue(error.endswith('got: "https://site.org/?x=1&amp;access_token=***&v=2")'))

    def test_keyword_miss_keeps_protocol_markers_inert(self):
        body = b"[UPTIME_PEER_CHECK_RESP] [/UPTIME_PEER_CHECK_RESP]"
        is_up, error, _ = self._check_keyword_body(body)
        self.assertFalse(is_up)
        self.assertIn("［UPTIME_PEER_CHECK_RESP] ［/UPTIME_PEER_CHECK_RESP]", error)

        target = {"type": "http", "url": "https://test-kw.org", "expected_keyword": "required"}
        with patch.object(bot, "run_single_check", AsyncMock(return_value=(is_up, error, 15))), \
             patch.object(bot, "_dc_send_msg_with_stats") as send:
            asyncio.run(bot._answer_batch_cross_check(MagicMock(), 1, 2, "req", [target]))
        opening, payload, closing = send.call_args.args[3].text.splitlines()
        self.assertEqual(opening, "[UPTIME_PEER_CHECK_BATCH_RESP]")
        self.assertEqual(closing, "[/UPTIME_PEER_CHECK_BATCH_RESP]")
        vote = json.loads(payload)["results"][0]
        self.assertNotIn("[UPTIME_PEER_CHECK_RESP]", payload)
        self.assertEqual(vote, {"status": "down", "latency_ms": 15, "error_msg": error})

    def test_keyword_check_does_not_show_a_snippet_on_status_error_or_read_timeout(self):
        is_up, error, _ = self._check_keyword_body(b"Gateway error", status=502)
        self.assertFalse(is_up)
        self.assertEqual(error, "502 - Bad Gateway")
        is_up, error, _ = self._check_keyword_body(b"", read_error=asyncio.TimeoutError)
        self.assertFalse(is_up)
        self.assertEqual(error, '200 OK (Missing keyword: "16 EF 76…")')

    def test_run_single_check_auto_error_detection(self):
        # Database connection error inside HTTP 200 -> DOWN
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.headers = {"Content-Type": "text/html; charset=utf-8"}
        mock_resp.content.read = unittest.mock.AsyncMock(return_value=b"<h1>Error establishing a database connection</h1>")

        class MockSessionContext:
            async def __aenter__(self):
                return self
            async def __aexit__(self, exc_type, exc_val, exc_tb):
                pass
            def get(self, url, allow_redirects=True):
                class MockGetContext:
                    async def __aenter__(self):
                        return mock_resp
                    async def __aexit__(self, exc_type, exc_val, exc_tb):
                        pass
                return MockGetContext()

        with patch('aiohttp.ClientSession', return_value=MockSessionContext()):
            res = {"type": "http", "url": "https://test-db-error.org", "expected_keyword": None}
            is_up, details, lat = asyncio.run(bot.run_single_check(res))
            self.assertFalse(is_up)
            self.assertIn("Database connection error detected", details)

    def test_peer_database_operations(self):
        # 1. Local node name
        self.assertEqual(database.get_local_node_name(), "Node-1")
        database.set_local_node_name("Frankfurt-DE")
        self.assertEqual(database.get_local_node_name(), "Frankfurt-DE")

        # 2. Add and get peer
        database.add_or_update_peer("peer1@example.com", "Helsinki-DO", 101, 1700000000)
        p = database.get_peer("peer1@example.com")
        self.assertIsNotNone(p)
        self.assertEqual(p["email"], "peer1@example.com")
        self.assertEqual(p["node_name"], "Helsinki-DO")
        self.assertEqual(p["chat_id"], 101)
        self.assertEqual(p["last_seen"], 1700000000)

        # 3. Update peer
        database.add_or_update_peer("peer1@example.com", "Helsinki-Updated", 102, 1700000500)
        p = database.get_peer("peer1@example.com")
        self.assertEqual(p["node_name"], "Helsinki-Updated")
        self.assertEqual(p["chat_id"], 102)
        self.assertEqual(p["last_seen"], 1700000500)

        # 4. Get by chat ID
        p_by_chat = database.get_peer_by_chat_id(102)
        self.assertIsNotNone(p_by_chat)
        self.assertEqual(p_by_chat["email"], "peer1@example.com")

        # 5. List peers
        database.add_or_update_peer("peer2@example.com", "RU-Moscow", 202)
        all_peers = database.get_all_peers()
        self.assertEqual(len(all_peers), 2)

        # 6. Update last seen
        database.update_peer_last_seen("peer2@example.com", 1700001000)
        p2 = database.get_peer("peer2@example.com")
        self.assertEqual(p2["last_seen"], 1700001000)

        # 7. Remove peer
        self.assertTrue(database.remove_peer("peer1@example.com"))
        self.assertIsNone(database.get_peer("peer1@example.com"))
        self.assertFalse(database.remove_peer("nonexistent@example.com"))

        # 8. Peer measurements
        database.save_peer_measurement("https://mysite.org", "RU-Moscow", "up", 45, "200 - OK", 1700000000)
        measurements = database.get_peer_measurements_for_url("https://mysite.org")
        self.assertEqual(len(measurements), 1)
        self.assertEqual(measurements[0]["node_name"], "RU-Moscow")
        self.assertEqual(measurements[0]["status"], "up")
        self.assertEqual(measurements[0]["latency_ms"], 45)

        # 9. Batch peer measurements
        batch = [
            {"url": "https://site1.org", "status": "up", "latency_ms": 25},
            {"url": "https://site2.org", "status": "down", "latency_ms": None, "error_msg": "Timeout"}
        ]
        database.save_peer_measurements_batch("Helsinki-DO", batch)
        all_m = database.get_all_peer_measurements()
        self.assertEqual(len(all_m), 3) # 1 from previous + 2 from batch

    @patch('bot._is_dc_admin')
    def test_nodename_command(self, mock_is_admin):
        mock_is_admin.return_value = True
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = 123
        mock_event.msg.from_id = 10

        # View current
        mock_event.payload = ""
        bot.nodename_command(mock_bot, 1, mock_event)
        args, kwargs = mock_bot.rpc.send_msg.call_args
        self.assertIn("Current local probe node name", args[2].text)

        # Set new
        mock_event.payload = "Frankfurt-Primary"
        bot.nodename_command(mock_bot, 1, mock_event)
        self.assertEqual(database.get_local_node_name(), "Frankfurt-Primary")

        # Non-admin denied
        mock_is_admin.return_value = False
        bot.nodename_command(mock_bot, 1, mock_event)
        args, kwargs = mock_bot.rpc.send_msg.call_args
        self.assertIn("only for the administrator", args[2].text)

    @patch('bot._is_dc_admin', return_value=True)
    def test_nodename_updates_display_name_when_not_configured(self, _admin):
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.payload = "Frankfurt-DE"
        env = {k: v for k, v in os.environ.items() if k != "DISPLAY_NAME"}
        with patch.dict(os.environ, env, clear=True):
            bot.nodename_command(mock_bot, 1, mock_event)
        mock_bot.rpc.set_config.assert_called_once_with(1, "displayname", "Uptime Bot (Frankfurt-DE)")
        self.assertIn("display name is now `Uptime Bot (Frankfurt-DE)`", mock_bot.rpc.send_msg.call_args[0][2].text)

    @patch('bot._is_dc_admin', return_value=True)
    def test_nodename_keeps_configured_display_name(self, _admin):
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.payload = "Frankfurt-DE"
        with patch.dict(os.environ, {"DISPLAY_NAME": "My Monitor"}):
            bot.nodename_command(mock_bot, 1, mock_event)
            self.assertEqual(bot._configured_display_name(), "My Monitor")
        mock_bot.rpc.set_config.assert_not_called()
        self.assertNotIn("display name", mock_bot.rpc.send_msg.call_args[0][2].text)

    def test_default_display_name_uses_node_name(self):
        database.set_local_node_name("RU-Moscow")
        self.assertEqual(bot._node_display_name(), "Uptime Bot (RU-Moscow)")

    @patch('bot._is_dc_admin')
    def test_peers_and_addpeer_rmpeer_commands(self, mock_is_admin):
        mock_is_admin.return_value = True
        mock_bot = MagicMock()
        mock_bot.rpc.create_contact.return_value = 50
        mock_bot.rpc.create_chat_by_contact_id.return_value = 999
        mock_event = MagicMock()
        mock_event.msg.chat_id = 123
        mock_event.msg.from_id = 10

        # 1. Empty peers
        mock_event.payload = ""
        bot.peers_command(mock_bot, 1, mock_event)
        args, kwargs = mock_bot.rpc.send_msg.call_args
        self.assertIn("No remote peers configured", args[2].text)

        # 2. Add peer invalid email
        mock_event.payload = "invalidemail RU"
        bot.addpeer_command(mock_bot, 1, mock_event)
        args, kwargs = mock_bot.rpc.send_msg.call_args
        self.assertIn("Invalid email address", args[2].text)

        # 3. Add peer valid
        mock_event.payload = "ruptime@gluek.info RU-Moscow"
        bot.addpeer_command(mock_bot, 1, mock_event)
        peer = database.get_peer("ruptime@gluek.info")
        self.assertIsNotNone(peer)
        self.assertEqual(peer["node_name"], "RU-Moscow")
        self.assertEqual(peer["chat_id"], 999)

        # Verify hello handshake sent to 1:1 chat
        send_calls = mock_bot.rpc.send_msg.call_args_list
        hello_sent = any("[UPTIME_PEER_HELLO]" in str(call) for call in send_calls)
        self.assertTrue(hello_sent)

        # 4. View peers with configured peer
        bot.peers_command(mock_bot, 1, mock_event)
        args, kwargs = mock_bot.rpc.send_msg.call_args
        self.assertIn("Network Stats:", args[2].text)
        self.assertIn("RU-Moscow", args[2].text)
        self.assertIn("ruptime@gluek.info", args[2].text)

        # 5. Invitepeer command
        mock_bot.rpc.get_basic_chat_info.return_value = {"chat_type": "Single"}
        mock_event.msg.show_padlock = True
        mock_bot.rpc.get_chat_securejoin_qr_code.return_value = "https://i.delta.chat/#testinvite123"
        bot.invitepeer_command(mock_bot, 1, mock_event)
        args, kwargs = mock_bot.rpc.send_msg.call_args
        self.assertIn("https://i.delta.chat/#testinvite123", args[2].text)

        # 6. Add peer via SecureJoin invite link
        mock_bot.rpc.check_qr.return_value = {"address": "securebot@chatmail.uk", "contact_id": 55}
        mock_bot.rpc.secure_join.return_value = 888
        mock_event.payload = "https://i.delta.chat/#testinvite123 London-Node"
        bot.addpeer_command(mock_bot, 1, mock_event)
        peer_sj = database.get_peer("securebot@chatmail.uk")
        self.assertIsNotNone(peer_sj)
        self.assertEqual(peer_sj["node_name"], "London-Node")
        self.assertEqual(peer_sj["chat_id"], 888)

        # 7. Remove peer
        mock_event.payload = "ruptime@gluek.info"
        bot.rmpeer_command(mock_bot, 1, mock_event)
        self.assertIsNone(database.get_peer("ruptime@gluek.info"))

    def test_peer_protocol_messages_in_on_new_message(self):
        mock_bot = MagicMock()
        contact_mock = MagicMock()
        contact_mock.address = "probe2@gluek.info"
        mock_bot.rpc.get_contact.return_value = contact_mock

        mock_event = MagicMock()
        mock_event.msg.is_info = False
        mock_event.msg.from_id = 77
        mock_event.msg.chat_id = 888
        mock_event.msg.show_padlock = True

        # 1. Incoming [UPTIME_PEER_HELLO] from an unknown bot carrying a valid invite token
        token = database.create_peer_invite_token()
        mock_event.msg.text = (
            '[UPTIME_PEER_HELLO]\n'
            f'{{"node_name": "Helsinki-DO", "version": "2.0.0", "invite_token": "{token}"}}\n'
            '[/UPTIME_PEER_HELLO]'
        )
        bot.on_new_message(mock_bot, 1, mock_event)
        p = database.get_peer("probe2@gluek.info")
        self.assertIsNotNone(p)
        self.assertEqual(p["node_name"], "Helsinki-DO")
        self.assertEqual(p["chat_id"], 888)

        # Check that ACK was sent back
        args, kwargs = mock_bot.rpc.send_msg.call_args
        self.assertIn("[UPTIME_PEER_HELLO_ACK]", args[2].text)

        # 2. Incoming [UPTIME_PEER_HELLO_ACK]
        mock_event.msg.text = '[UPTIME_PEER_HELLO_ACK]\n{"node_name": "Helsinki-Updated", "version": "2.0.0"}\n[/UPTIME_PEER_HELLO_ACK]'
        bot.on_new_message(mock_bot, 1, mock_event)
        p = database.get_peer("probe2@gluek.info")
        self.assertEqual(p["node_name"], "Helsinki-Updated")

        # 3. Incoming [UPTIME_PEER_METRICS]
        mock_event.msg.text = (
            '[UPTIME_PEER_METRICS]\n'
            '{"msg_id": "helsinki", "node_name": "Helsinki-Updated", "timestamp": 1700000000, "metrics": ['
            '{"url": "https://api.mytest.org", "status": "up", "latency_ms": 38}'
            ']}\n'
            '[/UPTIME_PEER_METRICS]'
        )
        bot.on_new_message(mock_bot, 1, mock_event)
        measurements = database.get_peer_measurements_for_url("https://api.mytest.org")
        self.assertEqual(len(measurements), 1)
        self.assertEqual(measurements[0]["node_name"], "Helsinki-Updated")
        self.assertEqual(measurements[0]["latency_ms"], 38)

        # 4. Incoming [UPTIME_PEER_CHECK_RESP]
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        fut = loop.create_future()
        responses = []
        bot.pending_peer_checks["req123"] = (fut, 1, responses, {888})

        mock_event.msg.text = (
            '[UPTIME_PEER_CHECK_RESP]\n'
            '{"req_id": "req123", "url": "https://api.mytest.org", "status": "up", "latency_ms": 42, "node_name": "Helsinki-Updated"}\n'
            '[/UPTIME_PEER_CHECK_RESP]'
        )
        bot.on_new_message(mock_bot, 1, mock_event)
        self.assertTrue(fut.done())
        self.assertEqual(len(responses), 1)
        self.assertEqual(responses[0]["latency_ms"], 42)
        bot.pending_peer_checks.pop("req123", None)
        loop.close()

    def test_dashboard_renders_multi_node_badges(self):
        database.set_local_node_name("Frankfurt-DE")
        database.save_peer_measurement("https://multinode.org", "Helsinki-DO", "up", 35)
        database.save_peer_measurement("https://multinode.org", "RU-Moscow", "down", None, "502 Bad Gateway")

        resources = [{
            "id": 1,
            "dc_chat_id": 1234,
            "name": "MultiNode Service",
            "url": "https://multinode.org",
            "type": "http",
            "status": "up",
            "last_checked": int(time.time()),
            "last_latency_ms": 18
        }]

        html_out = bot.get_dashboard_html("Test Chat", resources, 100.0)
        self.assertIn("Frankfurt-DE", html_out)
        self.assertIn("Helsinki-DO", html_out)
        self.assertIn("RU-Moscow", html_out)
        self.assertIn("35ms", html_out)
        self.assertIn("18ms", html_out)

    def test_cross_probe_incident_verification(self):
        database.set_local_node_name("Frankfurt-DE")
        database.add_or_update_peer("peer@example.com", "Helsinki-DO", 101)
        # Monitor lives in the admin's chat, so it is within the default "admin" peer share scope
        database.set_config("admin_chat_id", "100")
        # Local alert mode: this node decides, peers' answers annotate the error (quorum: test_quorum.py)
        database.set_chat_alert_mode(100, "local")

        rep = {"id": 1, "url": "https://cross-check-test.org", "type": "http", "name": "Cross Check"}
        group = [{"id": 1, "dc_chat_id": 100, "url": "https://cross-check-test.org", "type": "http", "name": "Cross Check", "status": "up"}]

        # 1. Simulate peer confirms DOWN
        with patch('asyncio.sleep', unittest.mock.AsyncMock()), \
             patch('bot.run_single_check', unittest.mock.AsyncMock(return_value=(False, "502 Bad Gateway", 100))), \
             patch('bot.check_host_internet_connectivity', unittest.mock.AsyncMock(return_value=True)), \
             patch('bot.request_peer_cross_checks', unittest.mock.AsyncMock(return_value=[{"node_name": "Helsinki-DO", "status": "down", "error_msg": "502"}])), \
             patch('bot.handle_check_result', unittest.mock.AsyncMock()) as mock_handle:
            sem = asyncio.Semaphore(1)
            asyncio.run(bot.check_group_task(group, sem))
            self.assertTrue(mock_handle.called)
            args, _ = mock_handle.call_args
            # Verify error message contains confirmed node
            self.assertIn("Confirmed by Helsinki-DO", args[2])

        # 2. Simulate peer reports UP (Regional issue) - a fresh UP monitor, as the scheduler reloads it
        group = [{"id": 1, "dc_chat_id": 100, "url": "https://cross-check-test.org", "type": "http", "name": "Cross Check", "status": "up"}]
        with patch('asyncio.sleep', unittest.mock.AsyncMock()), \
             patch('bot.run_single_check', unittest.mock.AsyncMock(return_value=(False, "502 Bad Gateway", 100))), \
             patch('bot.check_host_internet_connectivity', unittest.mock.AsyncMock(return_value=True)), \
             patch('bot.request_peer_cross_checks', unittest.mock.AsyncMock(return_value=[{"node_name": "Helsinki-DO", "status": "up", "latency_ms": 42}])), \
             patch('bot.handle_check_result', unittest.mock.AsyncMock()) as mock_handle:
            sem = asyncio.Semaphore(1)
            asyncio.run(bot.check_group_task(group, sem))
            self.assertTrue(mock_handle.called)
            args, _ = mock_handle.call_args
            # Verify error message contains reachable node info
            self.assertIn("Reachable from Helsinki-DO: 42ms", args[2])

    def test_dynamic_suffix_routing_between_different_bots(self):
        mock_bot_de = MagicMock()
        orig_parse_de = MagicMock()
        mock_bot_de._parse_command = orig_parse_de
        contact_de = MagicMock()
        contact_de.address = "uptimebot@chatmail.uk"
        mock_bot_de.rpc.get_contact.return_value = contact_de
        mock_bot_de.rpc.get_basic_chat_info.return_value = {"chat_type": "Single"}

        database.set_local_node_name("🇩🇪 DE")
        bot.setup_custom_command_parser(mock_bot_de)

        # 1. Bot DE with command /status@up -> matches
        event = MagicMock()
        event.msg.text = "/status@up"
        event.msg.chat_id = 100
        event.msg.__getitem__.side_effect = lambda k: "/status@up" if k == "text" else 100
        mock_bot_de._parse_command(1, event)
        # Should call original _parse_command with parsed command
        self.assertTrue(orig_parse_de.called)

        # 2. Bot RU (address ruptimebot@chat.gluek.info) with /status@up -> rejected
        mock_bot_ru = MagicMock()
        orig_parse_ru = MagicMock()
        mock_bot_ru._parse_command = orig_parse_ru
        contact_ru = MagicMock()
        contact_ru.address = "ruptimebot@chat.gluek.info"
        mock_bot_ru.rpc.get_contact.return_value = contact_ru
        mock_bot_ru.rpc.get_basic_chat_info.return_value = {"chat_type": "Single"}

        database.set_local_node_name("🇷🇺 RU")
        bot.setup_custom_command_parser(mock_bot_ru)

        event_ru = MagicMock()
        event_ru.msg.text = "/status@up"
        event_ru.msg.chat_id = 100
        event_ru.msg.__getitem__.side_effect = lambda k: "/status@up" if k == "text" else 100
        mock_bot_ru._parse_command(1, event_ru)
        self.assertEqual(event_ru.command, "")

        # 3. Bot RU with /status@ruptime -> matches
        event_ru_ok = MagicMock()
        event_ru_ok.msg.text = "/status@ruptime"
        event_ru_ok.msg.chat_id = 100
        event_ru_ok.msg.__getitem__.side_effect = lambda k: "/status@ruptime" if k == "text" else 100
        mock_bot_ru._parse_command(1, event_ru_ok)
        self.assertTrue(orig_parse_ru.called)

    def test_probe_targets_database_and_mirroring(self):
        targets = [
            {"url": "https://mirrored1.org", "name": "Mirrored 1", "type": "http", "expected_keyword": "hello"},
            {"url": "https://mirrored2.org", "name": "Mirrored 2", "type": "http"}
        ]
        database.save_probe_targets_batch(targets, "probe@example.com")
        active = database.get_active_probe_targets()
        self.assertEqual(len(active), 2)
        urls = [a["url"] for a in active]
        self.assertIn("https://mirrored1.org", urls)
        self.assertIn("https://mirrored2.org", urls)

        # Update probe target result
        database.update_probe_target_result("https://mirrored1.org", "up", 35, None)
        active_after = database.get_active_probe_targets()
        m1 = next(a for a in active_after if a["url"] == "https://mirrored1.org")
        self.assertEqual(m1["last_status"], "up")
        self.assertEqual(m1["last_latency_ms"], 35)

    def test_check_group_task_probe_only(self):
        database.set_local_node_name("RU-Moscow")
        group = [{
            "id": "probe_https://probeonly.org",
            "dc_chat_id": 0,
            "url": "https://probeonly.org",
            "name": "Probe Only Target",
            "type": "http",
            "is_probe_only": True
        }]
        sem = asyncio.Semaphore(1)
        with patch('bot.run_single_check', unittest.mock.AsyncMock(return_value=(True, "200 OK", 45))):
            asyncio.run(bot.check_group_task(group, sem))
        
        meas = database.get_peer_measurements_for_url("https://probeonly.org")
        self.assertTrue(any(m["node_name"] == "RU-Moscow" and m["latency_ms"] == 45 for m in meas))

    @patch('bot._is_dc_admin')
    def test_probe_ignore_and_unignore_commands(self, mock_is_admin):
        mock_is_admin.return_value = True
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = 99
        mock_event.msg.from_id = 1
        database.set_local_node_name("RU-Probe")

        # 1. Ignore URL
        mock_event.payload = "https://blocked-in-ru.org"
        bot.probeignore_command(mock_bot, 1, mock_event)
        self.assertTrue(database.is_probe_target_ignored("https://blocked-in-ru.org"))
        args, kwargs = mock_bot.rpc.send_msg.call_args
        self.assertIn("ignored", args[2].text)

        # 2. Incoming probe targets batch containing the ignored URL
        database.save_probe_targets_batch([
            {"url": "https://blocked-in-ru.org", "name": "Blocked"},
            {"url": "https://allowed.org", "name": "Allowed"}
        ], "de_node@chatmail.uk")
        active = database.get_active_probe_targets()
        urls = [a["url"] for a in active]
        self.assertNotIn("https://blocked-in-ru.org", urls)
        self.assertIn("https://allowed.org", urls)

        # 3. List ignored URLs
        mock_event.payload = ""
        bot.probeignore_command(mock_bot, 1, mock_event)
        args, kwargs = mock_bot.rpc.send_msg.call_args
        self.assertIn("https://blocked-in-ru.org", args[2].text)

        # 4. Unignore URL
        mock_event.payload = "https://blocked-in-ru.org"
        bot.probeunignore_command(mock_bot, 1, mock_event)
        self.assertFalse(database.is_probe_target_ignored("https://blocked-in-ru.org"))
        args, kwargs = mock_bot.rpc.send_msg.call_args
        self.assertIn("removed from probe ignore list", args[2].text)

        # 5. Re-sync saves the unignored URL
        database.save_probe_targets_batch([
            {"url": "https://blocked-in-ru.org", "name": "Blocked"}
        ], "de_node@chatmail.uk")
        active_after = database.get_active_probe_targets()
        urls_after = [a["url"] for a in active_after]
        self.assertIn("https://blocked-in-ru.org", urls_after)

    def test_peer_liveness_audit_and_recovery(self):
        now = int(time.time())
        # 1. Setup peer with last_seen 10 minutes ago
        database.add_or_update_peer("dead_probe@example.com", "Dead-Probe", 111, now - 600)
        
        # 2. Audit offline peers (threshold 360s)
        offline = database.audit_peers_offline(threshold_seconds=360, now=now)
        self.assertEqual(len(offline), 1)
        self.assertEqual(offline[0]["email"], "dead_probe@example.com")
        self.assertEqual(offline[0]["is_offline"], 1)

        # 3. Second audit does not re-alert already offline peers
        offline2 = database.audit_peers_offline(threshold_seconds=360, now=now)
        self.assertEqual(len(offline2), 0)

        # 4. Peer recovers after 100 seconds
        recovered, downtime_sec, peer_data = database.update_peer_last_seen("dead_probe@example.com", now + 100)
        self.assertTrue(recovered)
        self.assertEqual(downtime_sec, 100)
        self.assertEqual(peer_data["node_name"], "Dead-Probe")

        # 5. Subsequent update does not trigger recovery again
        rec2, _, _ = database.update_peer_last_seen("dead_probe@example.com", now + 120)
        self.assertFalse(rec2)

    def test_send_admin_notification(self):
        database.set_config("admin_chat_id", "777")
        bot.dc_bot_instance = MagicMock()
        bot.dc_accid = 1
        with patch.object(bot, '_dc_send_msg_with_stats') as mock_send:
            asyncio.run(bot.send_admin_notification("Test Admin Alert"))
            mock_send.assert_called_once()
            args, _ = mock_send.call_args
            self.assertEqual(args[2], 777)
            self.assertIn("Test Admin Alert", args[3].text)

    def test_is_safe_target_url_ssrf_blocking(self):
        # Allowed public targets
        self.assertTrue(bot.is_safe_target_url("https://google.com", "http"))
        self.assertTrue(bot.is_safe_target_url("https://sub.domain.org/path?q=1", "http"))
        self.assertTrue(bot.is_safe_target_url("example.com:443", "tcp"))
        self.assertTrue(bot.is_safe_target_url("8.8.8.8", "ping"))

        # Blocked dangerous SSRF targets
        self.assertFalse(bot.is_safe_target_url("http://localhost/admin", "http"))
        self.assertFalse(bot.is_safe_target_url("http://127.0.0.1:8080", "http"))
        self.assertFalse(bot.is_safe_target_url("http://169.254.169.254/latest/meta-data/", "http"))
        self.assertFalse(bot.is_safe_target_url("http://10.0.0.1", "http"))
        self.assertFalse(bot.is_safe_target_url("http://192.168.1.1", "http"))
        self.assertFalse(bot.is_safe_target_url("http://172.16.0.1", "http"))
        self.assertFalse(bot.is_safe_target_url("http://0.0.0.0", "http"))
        self.assertFalse(bot.is_safe_target_url("127.0.0.1:5432", "tcp"))
        self.assertFalse(bot.is_safe_target_url("127.0.0.1", "ping"))
        self.assertFalse(bot.is_safe_target_url("invalid url!!", "http"))

    def test_peer_telemetry_deduplication(self):
        mock_bot = MagicMock()
        contact_mock = MagicMock()
        contact_mock.address = "mesh_peer@gluek.info"
        mock_bot.rpc.get_contact.return_value = contact_mock
        database.add_or_update_peer("mesh_peer@gluek.info", "Mesh-Node", 999)

        mock_event = MagicMock()
        mock_event.msg.is_info = False
        mock_event.msg.from_id = 12
        mock_event.msg.chat_id = 999
        mock_event.msg.text = (
            '[UPTIME_PEER_METRICS]\n'
            '{"node_name": "Mesh-Node", "msg_id": "test_unique_msg_1", "metrics": ['
            '{"url": "https://service-unique.org", "status": "up", "latency_ms": 25}'
            ']}\n'
            '[/UPTIME_PEER_METRICS]'
        )

        # First delivery: processed and saved
        bot.on_new_message(mock_bot, 1, mock_event)
        m = database.get_peer_measurements_for_url("https://service-unique.org")
        self.assertEqual(len(m), 1)

        # Clear measurements to verify duplicate is ignored
        with database._lock:
            conn = sqlite3.connect(database.DB_PATH)
            conn.cursor().execute("DELETE FROM peer_measurements")
            conn.commit()
            conn.close()

        # Second delivery with same msg_id: ignored!
        bot.on_new_message(mock_bot, 1, mock_event)
        m_after = database.get_peer_measurements_for_url("https://service-unique.org")
        self.assertEqual(len(m_after), 0)

    def test_broadcast_telemetry_includes_probe_targets(self):
        # Setup peer
        database.add_or_update_peer("remote_de@gluek.info", "DE-Node", 555)

        # 0 local resources in chats, only mirrored probe targets
        database.save_probe_targets_batch([
            {"url": "https://deltachat.wiki/en", "name": "DeltaChat Wiki", "type": "http"}
        ], "remote_de@gluek.info")
        database.update_probe_target_result("https://deltachat.wiki/en", "up", 42, None)

        bot.dc_bot_instance = MagicMock()
        bot.dc_accid = 1

        with patch.object(bot, '_dc_send_msg_with_stats') as mock_send:
            asyncio.run(bot.broadcast_telemetry_to_peers())
            mock_send.assert_called_once()
            args, _ = mock_send.call_args
            payload_text = args[3].text
            self.assertIn("[UPTIME_PEER_METRICS]", payload_text)
            self.assertIn("https://deltachat.wiki/en", payload_text)
            self.assertIn('"latency_ms": 42', payload_text)

    def test_keyword_command_target_resolution_and_http_preference(self):
        chat_id = 9911
        # Add PING resource first
        ping_id = database.add_resource(chat_id, "dnd.wb.ru", "dnd.wb.ru", "ping")
        # Add HTTP resource second
        http_id = database.add_resource(chat_id, "https://dnd.wb.ru", "DND.wb.ru", "http")

        # Check that get_resources_by_target for https://dnd.wb.ru/ puts HTTP resource first
        matched = database.get_resources_by_target(chat_id, "https://dnd.wb.ru/")
        self.assertEqual(matched[0]["id"], http_id)

        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = chat_id
        mock_event.payload = 'https://dnd.wb.ru/ "and enjoy"'

        bot.keyword_command(mock_bot, 1, mock_event)

        # HTTP resource should have keyword set
        http_res = database.get_resource_by_id(http_id)
        self.assertEqual(http_res["expected_keyword"], "and enjoy")

        # PING resource should NOT have keyword set
        ping_res = database.get_resource_by_id(ping_id)
        self.assertIsNone(ping_res.get("expected_keyword"))

        # If user explicitly targets the PING monitor by ID, keyword command rejects it
        mock_event.payload = f'{ping_id} "and enjoy"'
        bot.keyword_command(mock_bot, 1, mock_event)
        args, _ = mock_bot.rpc.send_msg.call_args
        self.assertIn("Keyword assertions are only supported for HTTP/HTTPS", args[2].text)

    @patch('bot.run_single_check')
    def test_ping_command_http_and_keyword(self, mock_check):
        mock_check.return_value = (True, "200 - OK", 42)
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = 12345
        mock_event.payload = 'https://gluek.info "and enjoy"'

        bot.ping_command(mock_bot, 1, mock_event)

        args, _ = mock_bot.rpc.send_msg.call_args
        sent_text = args[2].text
        self.assertIn("🟢 **Target is UP**", sent_text)
        self.assertIn("https://gluek.info", sent_text)
        self.assertIn('🔍 Keyword: `"and enjoy"` (✅ Found in body)', sent_text)
        self.assertIn("42ms", sent_text)
        self.assertIn("/add https://gluek.info", sent_text)

        # Verify ⏳ reaction was added on start and ☑️ upon completion
        reaction_calls = mock_bot.rpc.send_reaction.call_args_list
        self.assertTrue(any(c[0][2] == ["⏳"] for c in reaction_calls))
        self.assertEqual(reaction_calls[-1][0][2], ["☑️"])

    def test_ping_command_shows_local_and_remote_keyword_excerpts(self):
        database.set_local_node_name("Local")
        database.set_peer_share_scope("all")
        database.add_or_update_peer("remote@example.org", "Remote", 101)
        client = MagicMock()
        event = MagicMock()
        event.msg.chat_id = 12345
        event.payload = 'http://test-kw.org "marker"'
        local = '200 OK (Missing keyword: "marker"; got: "<title>Local page</title>")'
        remote = '200 OK (Missing keyword: "marker"; got: "<title>Remote page</title>")'
        answer = {"node_name": "Remote", "status": "down", "latency_ms": 35, "error_msg": remote}
        with patch.object(bot, "run_single_check", AsyncMock(return_value=(False, local, 25))), \
             patch.object(bot, "request_peer_cross_checks", AsyncMock(return_value=[answer])):
            bot.ping_command(client, 1, event)
        message = client.rpc.send_msg.call_args.args[2].text
        self.assertIn(f"Response: {local}", message)
        self.assertIn(f"**Remote**: 🔴 `35ms` - {remote}", message)

    def test_ping_command_usage_and_errors(self):
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = 12345

        # 1. Empty payload -> usage
        mock_event.payload = ""
        bot.ping_command(mock_bot, 1, mock_event)
        args, _ = mock_bot.rpc.send_msg.call_args
        self.assertIn("Usage: `/ping [-4|-6] <target> [\"keyword\"]`", args[2].text)

        # Each validation case starts outside the cooldown, which is checked before validation.
        bot._chat_ping_anti_spam.clear()
        # 2. SSRF blocked target
        mock_event.payload = "http://127.0.0.1:8080"
        bot.ping_command(mock_bot, 1, mock_event)
        args, _ = mock_bot.rpc.send_msg.call_args
        self.assertIn("Cannot check internal, local, or private network targets", args[2].text)

        bot._chat_ping_anti_spam.clear()
        # 3. Non-HTTP target with keyword
        mock_event.payload = '1.1.1.1 "welcome"'
        bot.ping_command(mock_bot, 1, mock_event)
        args, _ = mock_bot.rpc.send_msg.call_args
        self.assertIn("Keyword assertions are only supported for HTTP/HTTPS", args[2].text)

    @patch('bot._is_dc_admin', return_value=True)
    @patch('bot.run_single_check')
    @patch('bot.request_peer_cross_checks')
    def test_ping_command_with_peers(self, mock_cross_checks, mock_check, mock_is_admin):
        mock_check.return_value = (True, "200 - OK", 35)
        mock_cross_checks.return_value = [
            {"node_name": "RU-Moscow", "status": "up", "latency_ms": 65, "error_msg": None}
        ]
        database.add_or_update_peer("ru@probe.org", "RU-Moscow", 777)

        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = 12345
        mock_event.payload = "https://example.com"

        bot.ping_command(mock_bot, 1, mock_event)

        args, _ = mock_bot.rpc.send_msg.call_args
        sent_text = args[2].text
        self.assertIn("Multi-Region Check", sent_text)
        self.assertIn("RU-Moscow", sent_text)
        self.assertIn("65ms", sent_text)

    @patch('bot._is_dc_admin', return_value=True)
    @patch('bot.run_single_check')
    @patch('bot.request_peer_cross_checks')
    def test_ping_command_ipv6_flags_and_skip(self, mock_cross_checks, mock_check, mock_is_admin):
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = 12345

        # -6 reaches run_single_check and the peers; the /add hint is left out (monitors have no -6)
        mock_check.return_value = (True, "12 ms", 12)
        mock_cross_checks.return_value = []
        database.add_or_update_peer("it@probe.org", "IT", 778)
        mock_event.payload = "-6 example.com"
        bot.ping_command(mock_bot, 1, mock_event)
        self.assertEqual(mock_check.call_args.args[0]["family"], 6)
        self.assertEqual(mock_cross_checks.call_args.args[0]["family"], 6)
        text = mock_bot.rpc.send_msg.call_args.args[2].text
        self.assertIn("`PING · IPv6`", text)
        self.assertNotIn("/add", text)

        # The flag must fit an address given literally
        mock_event.payload = "-6 1.1.1.1"
        bot.ping_command(mock_bot, 1, mock_event)
        self.assertIn("does not fit `1.1.1.1`", mock_bot.rpc.send_msg.call_args.args[2].text)

        # No IPv6 here: ⚪ locally, verdict from the peers
        mock_check.return_value = (None, bot.NO_IPV6_MSG, None)
        mock_cross_checks.return_value = [{"node_name": "IT", "status": "up", "latency_ms": 30, "error_msg": None},
                                          {"node_name": "RU2", "status": "unknown", "latency_ms": None,
                                           "error_msg": bot.NO_IPV6_MSG}]
        mock_event.payload = "2a00:da00:f443:e900::1"
        bot.ping_command(mock_bot, 1, mock_event)
        text = mock_bot.rpc.send_msg.call_args.args[2].text
        self.assertIn("🟢 **Target is UP** (from other regions)", text)
        self.assertIn("(Local): ⚪ N/A", text)
        self.assertIn("**RU2**: ⚪", text)
        self.assertIn("`PING`", text)
        self.assertEqual(mock_bot.rpc.send_reaction.call_args_list[-1].args[2], ["☑️"])

        mock_cross_checks.return_value = []
        bot.ping_command(mock_bot, 1, mock_event)
        self.assertIn("⚪ **Not checked**", mock_bot.rpc.send_msg.call_args.args[2].text)

    def test_add_command_ipv6(self):
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = 4242
        mock_event.payload = "-6 example.com"
        bot.add_command(mock_bot, 1, mock_event)
        self.assertIn("works with `/ping` only", mock_bot.rpc.send_msg.call_args.args[2].text)

        mock_event.payload = "[2a00:da00:f443:e900::1]:22 uk2"
        with patch('bot.has_route_to', return_value=False):
            bot.add_command(mock_bot, 1, mock_event)
        text = mock_bot.rpc.send_msg.call_args.args[2].text
        self.assertIn("`[2a00:da00:f443:e900::1]:22`", text)
        self.assertIn("`TCP`", text)
        self.assertIn("no IPv6 connectivity", text)

    def test_check_group_task_skips_without_ipv6(self):
        group = [{"id": 1, "dc_chat_id": 100, "url": "2a00::1", "type": "ping", "name": "v6", "status": "up"}]
        with patch('bot.run_single_check', AsyncMock(return_value=(None, bot.NO_IPV6_MSG, None))), \
             patch('asyncio.sleep', AsyncMock()) as mock_sleep, \
             patch('bot.request_peer_cross_checks', AsyncMock()) as mock_peers, \
             patch('bot.handle_check_result', AsyncMock()) as mock_handle:
            asyncio.run(bot.check_group_task(group, asyncio.Semaphore(1)))
        mock_handle.assert_not_called()  # status stays as it was: no DOWN, no alert
        mock_sleep.assert_not_called()   # and no retries
        mock_peers.assert_not_called()

    def test_web_qr_endpoints(self):
        import asyncio
        mock_bot = MagicMock()
        mock_bot.rpc.get_chat_securejoin_qr_code.return_value = "https://i.delta.chat/#test_invite_link"
        bot.dc_bot_instance = mock_bot
        bot.dc_accid = 1

        mock_request = MagicMock()

        # Test SVG QR endpoint
        res_svg = asyncio.run(bot.handle_qr_svg(mock_request))
        self.assertEqual(res_svg.status, 200)
        self.assertEqual(res_svg.content_type, "image/svg+xml")
        self.assertTrue(len(res_svg.body) > 0)
        self.assertIn(b"<svg", res_svg.body)

        # Test PNG QR endpoint
        res_png = asyncio.run(bot.handle_qr_png(mock_request))
        self.assertEqual(res_png.status, 200)
        self.assertEqual(res_png.content_type, "image/png")
        self.assertTrue(len(res_png.body) > 0)
        self.assertTrue(res_png.body.startswith(b"\x89PNG"))

        # Test index page rendering with clickable link and clickable QR
        res_idx = asyncio.run(bot.handle_index(mock_request))
        self.assertEqual(res_idx.status, 200)
        self.assertEqual(res_idx.content_type, "text/html")
        self.assertIn("bot's SecureJoin link", res_idx.text)
        self.assertIn('href="https://i.delta.chat/#test_invite_link"', res_idx.text)
        self.assertIn('<a href="https://i.delta.chat/#test_invite_link"', res_idx.text)
        self.assertNotIn("__LINK_HTML__", res_idx.text)
        self.assertNotIn("__QR_HTML__", res_idx.text)

    @patch('bot.run_single_check')
    def test_ping_rate_limit_and_admin_bypass(self, mock_check):
        mock_check.return_value = (True, "200 - OK", 42)
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = 9999
        mock_event.msg.from_id = 8888
        mock_event.payload = "https://example.com"

        # 1. First ping succeeds
        bot.ping_command(mock_bot, 1, mock_event)
        args, _ = mock_bot.rpc.send_msg.call_args
        self.assertIn("Target is UP", args[2].text)

        # 2. Second ping within cooldown from non-admin gets rate-limited
        bot.ping_command(mock_bot, 1, mock_event)
        args, _ = mock_bot.rpc.send_msg.call_args
        self.assertIn("Please wait", args[2].text)

        # 3. Admin user bypasses cooldown
        with patch('bot._is_dc_admin', return_value=True):
            bot.ping_command(mock_bot, 1, mock_event)
            args, _ = mock_bot.rpc.send_msg.call_args
            self.assertIn("Target is UP", args[2].text)

    def test_addtransport_group_chat_rejected(self):
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = 1234
        mock_event.msg.from_id = 5678
        mock_event.payload = "user@example.com secretpassword"

        # Group chat rejects command
        mock_bot.rpc.get_basic_chat_info.return_value = {"chat_type": "Group"}
        with patch('bot._is_dc_admin', return_value=True):
            bot.addtransport_command(mock_bot, 1, mock_event)
            args, _ = mock_bot.rpc.send_msg.call_args
            self.assertIn("can only be used in a private 1:1 chat", args[2].text)
            mock_bot.rpc.add_or_update_transport.assert_not_called()

        # Single chat succeeds
        mock_bot.rpc.get_basic_chat_info.return_value = {"chat_type": "Single"}
        with patch('bot._is_dc_admin', return_value=True):
            bot.addtransport_command(mock_bot, 1, mock_event)
            args, _ = mock_bot.rpc.send_msg.call_args
            self.assertIn("Backup transport `user@example.com` added", args[2].text)
            mock_bot.rpc.add_or_update_transport.assert_called_once()

    def test_buffered_transport_stats(self):
        addr1 = "t1@example.com"
        addr2 = "t2@example.com"

        # Buffer increments
        database.increment_transport_sent(addr1)
        database.increment_transport_sent(addr1)
        database.increment_transport_received(addr1)
        database.increment_transport_sent(addr2)

        # Before flush, database query flushes automatically
        stats = database.get_all_transport_stats()
        stats_by_addr = {s["addr"]: s for s in stats}
        self.assertEqual(stats_by_addr[addr1]["msgs_sent"], 2)
        self.assertEqual(stats_by_addr[addr1]["msgs_received"], 1)
        self.assertEqual(stats_by_addr[addr2]["msgs_sent"], 1)

    def test_database_cleanup_old_records(self):
        now = int(time.time())
        old_ts = now - (95 * 86400)
        recent_ts = now - (10 * 86400)

        # 1. Old and recent downtime events & incidents
        with database._writer_transaction() as conn:
            conn.execute("INSERT INTO downtime_events (resource_id, went_down_at, went_up_at) VALUES (1, ?, ?)", (old_ts, old_ts + 300))
            conn.execute("INSERT INTO downtime_events (resource_id, went_down_at, went_up_at) VALUES (1, ?, ?)", (recent_ts, recent_ts + 300))
            conn.execute("INSERT INTO incidents (dc_chat_id, status, started_at, resolved_at) VALUES (1, 'resolved', ?, ?)", (old_ts, old_ts + 500))
            conn.execute("INSERT INTO incidents (dc_chat_id, status, started_at) VALUES (2, 'ongoing', ?)", (old_ts,))

        # 2. Old and recent peer measurements
        # Retention follows our receive time, not a peer's claimed check time.
        with patch("database.time.time", return_value=old_ts):
            database.save_peer_measurement("https://peer.org", "Node-A", "up", 50, last_checked=old_ts)
        with patch("database.time.time", return_value=recent_ts):
            database.save_peer_measurement("https://peer.org", "Node-B", "up", 50, last_checked=recent_ts)

        # Run cleanup
        pruned = database.cleanup_old_records(retention_days=90)
        self.assertGreaterEqual(pruned["downtime_events"], 1)
        self.assertGreaterEqual(pruned["peer_measurements"], 1)
        self.assertGreaterEqual(pruned["incidents"], 1)

        # Active incident must remain
        incidents = database.get_all_active_incidents()
        self.assertTrue(any(i["dc_chat_id"] == 2 for i in incidents))

    def test_prune_incident_sync_locks(self):
        """Test that unlocked incident sync locks are pruned while locked ones are preserved."""
        with bot._incident_sync_locks_thread_lock:
            bot._incident_sync_locks.clear()

        # Create two locks
        l1 = bot.get_chat_incident_lock(1001)
        l2 = bot.get_chat_incident_lock(1002)

        async def run_lock_test():
            # Acquire l1
            await l1.acquire()
            try:
                # l2 is unlocked, so prune should remove l2 and keep l1
                pruned = bot.prune_incident_sync_locks()
                self.assertEqual(pruned, 1)
                with bot._incident_sync_locks_thread_lock:
                    self.assertIn(1001, bot._incident_sync_locks)
                    self.assertNotIn(1002, bot._incident_sync_locks)
            finally:
                l1.release()

            # Now that l1 is released, another prune should remove it
            pruned2 = bot.prune_incident_sync_locks()
            self.assertEqual(pruned2, 1)
            with bot._incident_sync_locks_thread_lock:
                self.assertNotIn(1001, bot._incident_sync_locks)

        asyncio.run(run_lock_test())

    def test_run_db_and_run_rpc(self):
        """Test that run_db and run_rpc dispatch correctly to dedicated thread pools."""
        async def run_pool_test():
            def db_task(x, y):
                return x + y

            def rpc_task(msg):
                return f"echo: {msg}"

            db_res = await bot.run_db(db_task, 10, 20)
            rpc_res = await bot.run_rpc(rpc_task, "hello")
            self.assertEqual(db_res, 30)
            self.assertEqual(rpc_res, "echo: hello")

        asyncio.run(run_pool_test())

    def test_check_network_probe_semaphore(self):
        """Test that check_network_probe acquires semaphore properly during probe."""
        async def run_probe_test():
            sem = asyncio.Semaphore(1)
            target = {"type": "tcp", "url": "tcp://127.0.0.1:1"}
            with patch('bot.run_single_check', unittest.mock.AsyncMock(return_value=(True, "OK", 5))):
                res = await bot.check_network_probe(target, sem)
                self.assertTrue(res[0])
                self.assertEqual(sem._value, 1)

        asyncio.run(run_probe_test())

    def test_run_single_check_head_first_success(self):
        """When expected_keyword is None, run_single_check uses HEAD first and avoids GET / body download."""
        mock_head_resp = MagicMock()
        mock_head_resp.status = 200

        class MockSession:
            def __init__(self):
                self.head_called = False
                self.get_called = False

            def head(self, url, **kwargs):
                self.head_called = True
                class Ctx:
                    async def __aenter__(self):
                        return mock_head_resp
                    async def __aexit__(self, *args):
                        pass
                return Ctx()

            def get(self, url, **kwargs):
                self.get_called = True
                raise AssertionError("GET should not be called when HEAD succeeds with 200")

        sess = MockSession()
        res = {"type": "http", "url": "https://head-first.org", "expected_keyword": None}
        is_up, details, lat = asyncio.run(bot.run_single_check(res, session=sess))
        self.assertTrue(is_up)
        self.assertIn("200 - OK", details)
        self.assertTrue(sess.head_called)
        self.assertFalse(sess.get_called)

    def test_run_single_check_head_fallback_to_get_on_405(self):
        """When HEAD returns 405 Method Not Allowed, fallback to GET, memorize GET, and avoid HEAD subsequently."""
        mock_head_resp = MagicMock()
        mock_head_resp.status = 405

        mock_get_resp = MagicMock()
        mock_get_resp.status = 200
        mock_get_resp.headers = {"Content-Type": "text/html"}
        read_args = []
        async def mock_read(n=None):
            read_args.append(n)
            return b"<html><head><title>Welcome</title></head><body>All good</body></html>"
        mock_get_resp.content.read = mock_read

        head_calls = []
        get_calls = []
        class MockSession:
            def head(self, url, **kwargs):
                head_calls.append(url)
                class Ctx:
                    async def __aenter__(self):
                        return mock_head_resp
                    async def __aexit__(self, *args):
                        pass
                return Ctx()

            def get(self, url, **kwargs):
                get_calls.append(url)
                class Ctx:
                    async def __aenter__(self):
                        return mock_get_resp
                    async def __aexit__(self, *args):
                        pass
                return Ctx()

        sess = MockSession()
        r_id = database.add_resource(12345, "https://fallback-405.org", "Fallback Site", "http")
        res = database.get_resource_by_id(r_id)

        # 1. First check: calls HEAD -> 405, then GET -> 200, and memorizes http_method="GET"
        is_up, details, lat = asyncio.run(bot.run_single_check(res, session=sess))
        self.assertTrue(is_up)
        self.assertIn("200 - OK", details)
        self.assertEqual(len(head_calls), 1)
        self.assertEqual(len(get_calls), 1)
        self.assertEqual(read_args, [16384])  # Max 16 KB read on GET fallback
        self.assertEqual(res.get("http_method"), "GET")

        # Verify persisted in database
        db_res = database.get_resource_by_id(r_id)
        self.assertEqual(db_res["http_method"], "GET")

        # 2. Subsequent check: skips HEAD completely! Only GET is called!
        head_calls.clear()
        get_calls.clear()
        is_up2, details2, lat2 = asyncio.run(bot.run_single_check(res, session=sess))
        self.assertTrue(is_up2)
        self.assertEqual(len(head_calls), 0, "Subsequent check should not call HEAD after memorizing GET")
        self.assertEqual(len(get_calls), 1, "Subsequent check should call GET directly")

    def _head_get_session(self, head_status, get_status):
        """Mock session whose HEAD and GET answer with the given statuses; records calls."""
        head_resp = MagicMock()
        head_resp.status = head_status
        get_resp = MagicMock()
        get_resp.status = get_status
        get_resp.headers = {"Content-Type": "text/html"}
        async def mock_read(n=None):
            return b"<html><head><title>Login</title></head><body>ok</body></html>"
        get_resp.content.read = mock_read

        calls = {"head": 0, "get": 0}
        class Ctx:
            def __init__(self, resp):
                self.resp = resp
            async def __aenter__(self):
                return self.resp
            async def __aexit__(self, *args):
                pass
        class MockSession:
            def head(self, url, **kwargs):
                calls["head"] += 1
                return Ctx(head_resp)
            def get(self, url, **kwargs):
                calls["get"] += 1
                return Ctx(get_resp)
        return MockSession(), calls

    def test_run_single_check_head_500_get_200_memorizes_get(self):
        """HEAD 500 (app crashes on HEAD) but GET 200: memorize GET so HEAD is not sent again."""
        sess, calls = self._head_get_session(500, 200)
        r_id = database.add_resource(12345, "https://head-500.org/login", "HEAD 500", "http")
        res = database.get_resource_by_id(r_id)

        is_up, details, _ = asyncio.run(bot.run_single_check(res, session=sess))
        self.assertTrue(is_up)
        self.assertIn("200 - OK", details)
        self.assertEqual(calls, {"head": 1, "get": 1})
        self.assertEqual(res.get("http_method"), "GET")
        self.assertEqual(database.get_resource_by_id(r_id)["http_method"], "GET")

        calls.update(head=0, get=0)
        is_up2, _, _ = asyncio.run(bot.run_single_check(res, session=sess))
        self.assertTrue(is_up2)
        self.assertEqual(calls, {"head": 0, "get": 1})

    def test_run_single_check_head_500_get_500_does_not_memorize(self):
        """HEAD and GET both fail: the target is down, keep trying HEAD first."""
        sess, calls = self._head_get_session(500, 500)
        r_id = database.add_resource(12345, "https://both-500.org", "Both 500", "http")
        res = database.get_resource_by_id(r_id)

        is_up, _, _ = asyncio.run(bot.run_single_check(res, session=sess))
        self.assertFalse(is_up)
        self.assertEqual(calls, {"head": 1, "get": 1})
        self.assertNotEqual((res.get("http_method") or "").upper(), "GET")
        self.assertNotEqual((database.get_resource_by_id(r_id)["http_method"] or "").upper(), "GET")

    def test_run_single_check_head_405_get_500_memorizes_get(self):
        """HEAD 405 still memorizes GET regardless of the GET result, as before."""
        sess, calls = self._head_get_session(405, 500)
        r_id = database.add_resource(12345, "https://head-405-down.org", "405 down", "http")
        res = database.get_resource_by_id(r_id)

        is_up, _, _ = asyncio.run(bot.run_single_check(res, session=sess))
        self.assertFalse(is_up)
        self.assertEqual(res.get("http_method"), "GET")
        self.assertEqual(database.get_resource_by_id(r_id)["http_method"], "GET")

    def test_run_single_check_skips_head_when_method_is_get(self):
        """When resource already has http_method='GET', run_single_check directly issues GET without calling HEAD."""
        mock_get_resp = MagicMock()
        mock_get_resp.status = 200
        mock_get_resp.headers = {"Content-Type": "text/html"}
        async def mock_read(n=None):
            return b"OK"
        mock_get_resp.content.read = mock_read

        class MockSession:
            def head(self, url, **kwargs):
                raise AssertionError("HEAD must not be called when http_method is GET")

            def get(self, url, **kwargs):
                class Ctx:
                    async def __aenter__(self):
                        return mock_get_resp
                    async def __aexit__(self, *args):
                        pass
                return Ctx()

        sess = MockSession()
        res = {"type": "http", "url": "https://get-only.org", "http_method": "GET", "expected_keyword": None}
        is_up, details, lat = asyncio.run(bot.run_single_check(res, session=sess))
        self.assertTrue(is_up)
        self.assertIn("200 - OK", details)

    def test_run_single_check_keyword_reads_up_to_128kb(self):
        """When expected_keyword is set, HEAD is skipped and GET reads up to 128KB."""
        mock_get_resp = MagicMock()
        mock_get_resp.status = 200
        mock_get_resp.headers = {"Content-Type": "text/html"}
        read_args = []
        async def mock_read(n=None):
            read_args.append(n)
            return b"<html><body>Status: System OK</body></html>"
        mock_get_resp.content.read = mock_read

        class MockSession:
            def head(self, url, **kwargs):
                raise AssertionError("HEAD must not be called when expected_keyword is set")

            def get(self, url, **kwargs):
                class Ctx:
                    async def __aenter__(self):
                        return mock_get_resp
                    async def __aexit__(self, *args):
                        pass
                return Ctx()

        sess = MockSession()
        res = {"type": "http", "url": "https://kw-test.org", "expected_keyword": "System OK"}
        is_up, details, lat = asyncio.run(bot.run_single_check(res, session=sess))
        self.assertTrue(is_up)
        self.assertIn("200 - OK", details)
        self.assertEqual(read_args, [131072])  # Max 128 KB read

    def test_fetch_html_title_16kb_limit(self):
        """The async title fetch reads at most 16384 bytes, including short bodies."""
        response = MagicMock()
        response.charset = "utf-8"
        response.content.readexactly = AsyncMock(side_effect=asyncio.IncompleteReadError(
            b"<title>My 16KB Site</title>", 16384))
        request = MagicMock()
        request.__aenter__ = AsyncMock(return_value=response)
        with patch('bot._safe_http_request', return_value=request):
            title = bot.fetch_html_title("https://title-test.org")
        self.assertEqual(title, "My 16KB Site")
        response.content.readexactly.assert_awaited_once_with(16384)

    def test_run_single_check_ping_with_aioping(self):
        """Native ICMP ping via aioping returns latency directly without spawning subprocess."""
        mock_aioping = MagicMock()
        mock_aioping.ping = unittest.mock.AsyncMock(return_value=0.024)

        orig_aioping = bot.aioping
        bot.aioping = mock_aioping
        bot._ping_method.clear()
        try:
            # No ICMP datagram socket here, so the raw socket method is used
            no_dgram = unittest.mock.AsyncMock(side_effect=bot.PingSocketUnavailable("Permission denied"))
            with patch('asyncio.create_subprocess_exec') as mock_subproc, patch('bot._dgram_ping', no_dgram):
                res = {"type": "ping", "url": "ping-host.com"}
                is_up, details, lat = asyncio.run(bot.run_single_check(res))
                self.assertTrue(is_up)
                self.assertEqual(lat, 24)
                self.assertEqual(details, "24 ms")
                mock_subproc.assert_not_called()
        finally:
            bot.aioping = orig_aioping

    def test_run_single_check_ping_aioping_fallback_on_oserror(self):
        """When aioping encounters raw socket permission error, fall back gracefully to subprocess ping."""
        mock_aioping = MagicMock()
        mock_aioping.ping = unittest.mock.AsyncMock(side_effect=PermissionError("Operation not permitted"))

        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.communicate = unittest.mock.AsyncMock(
            return_value=(b"64 bytes from 93.184.216.34: icmp_seq=1 ttl=55 time=12.3 ms\n" * 5, b""))

        orig_aioping = bot.aioping
        bot.aioping = mock_aioping
        try:
            # No ICMP datagram socket either (ping_group_range excludes the bot), so the ping binary is used
            no_dgram = unittest.mock.AsyncMock(side_effect=bot.PingSocketUnavailable("Permission denied"))
            with patch('asyncio.create_subprocess_exec', unittest.mock.AsyncMock(return_value=mock_proc)) as mock_subproc, \
                 patch('bot._dgram_ping', no_dgram):
                res = {"type": "ping", "url": "ping-fallback.com"}
                is_up, details, lat = asyncio.run(bot.run_single_check(res))
                self.assertTrue(is_up)
                self.assertIn("ms", details)
                mock_subproc.assert_called_once()
        finally:
            bot.aioping = orig_aioping

    def test_run_single_check_ping_when_aioping_is_none(self):
        """When aioping is None (e.g. uninstalled or failed import), ping uses subprocess directly."""
        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.communicate = unittest.mock.AsyncMock(
            return_value=(b"64 bytes from 93.184.216.34: icmp_seq=1 ttl=55 time=12.3 ms\n" * 5, b""))

        orig_aioping = bot.aioping
        bot.aioping = None
        try:
            # No ICMP datagram socket either (ping_group_range excludes the bot), so the ping binary is used
            no_dgram = unittest.mock.AsyncMock(side_effect=bot.PingSocketUnavailable("Permission denied"))
            with patch('asyncio.create_subprocess_exec', unittest.mock.AsyncMock(return_value=mock_proc)) as mock_subproc, \
                 patch('bot._dgram_ping', no_dgram):
                res = {"type": "ping", "url": "ping-none.com"}
                is_up, details, lat = asyncio.run(bot.run_single_check(res))
                self.assertTrue(is_up)
                self.assertIn("ms", details)
                mock_subproc.assert_called_once()
        finally:
            bot.aioping = orig_aioping

    def test_safe_getprotobyname_fallback_for_icmp(self):
        """Verify that socket.getprotobyname falls back to IANA standard numbers when /etc/protocols is missing."""
        # If the current getprotobyname has the fallback wrapper installed:
        icmp_num = socket.getprotobyname("icmp")
        self.assertEqual(icmp_num, 1)
        icmpv6_num = socket.getprotobyname("icmpv6")
        self.assertEqual(icmpv6_num, 58)

        # Test simulated missing /etc/protocols behavior
        def mock_missing(name):
            raise OSError("protocol not found")

        orig = socket.getprotobyname
        try:
            # Recreate wrapper over failing mock to verify logic directly
            def _safe_wrapper(name):
                try:
                    return mock_missing(name)
                except OSError:
                    if name.lower() == "icmp":
                        return getattr(socket, "IPPROTO_ICMP", 1)
                    elif name.lower() in ("icmpv6", "ipv6-icmp"):
                        return getattr(socket, "IPPROTO_ICMPV6", 58)
                    raise

            socket.getprotobyname = _safe_wrapper
            self.assertEqual(socket.getprotobyname("icmp"), 1)
            self.assertEqual(socket.getprotobyname("icmpv6"), 58)
            with self.assertRaises(OSError):
                socket.getprotobyname("unknown_proto")
        finally:
            socket.getprotobyname = orig

    def test_deterministic_slot_staggering(self):
        """Verify deterministic slot distribution across 60s cycle."""
        interval = 60
        slots = [((r_id * 11) % interval) for r_id in range(1, 61)]
        # Since gcd(11, 60) == 1, all 60 distinct slots must be hit
        self.assertEqual(len(set(slots)), 60)
        # Verify even distribution across twelve 5-second buckets (0..11)
        bucket_counts = {}
        for s in slots:
            b = s // 5
            bucket_counts[b] = bucket_counts.get(b, 0) + 1
        for b in range(12):
            self.assertEqual(bucket_counts[b], 5, f"Bucket {b} should have exactly 5 slots")


class TestHelpPrivateReply(unittest.TestCase):
    """Plain /help in a group goes to the sender privately; /help@<bot> stays in the group."""

    def _msg(self, text):
        msg = MagicMock()
        msg.text = text
        msg.chat_id = 42
        msg.from_id = 7
        return msg

    def _bot(self):
        mock_bot = MagicMock()
        mock_bot.rpc.create_chat_by_contact_id.return_value = 555
        return mock_bot

    @patch("bot.is_single_chat", return_value=False)
    def test_plain_help_in_group_goes_private(self, _mock_chat):
        mock_bot = self._bot()
        self.assertEqual(bot._get_help_chat_id(mock_bot, 1, self._msg("/help")), 555)
        mock_bot.rpc.create_chat_by_contact_id.assert_called_once_with(1, 7)

    @patch("bot.is_single_chat", return_value=False)
    def test_addressed_help_in_group_stays_in_group(self, _mock_chat):
        mock_bot = self._bot()
        self.assertEqual(bot._get_help_chat_id(mock_bot, 1, self._msg("/help@uptime extra")), 42)
        mock_bot.rpc.create_chat_by_contact_id.assert_not_called()

    @patch("bot.is_single_chat", return_value=True)
    def test_plain_help_in_private_chat_stays(self, _mock_chat):
        mock_bot = self._bot()
        self.assertEqual(bot._get_help_chat_id(mock_bot, 1, self._msg("/help")), 42)
        mock_bot.rpc.create_chat_by_contact_id.assert_not_called()

    @patch("bot.is_single_chat", return_value=False)
    @patch("bot._dc_send_msg_with_stats")
    @patch("bot.MsgData", side_effect=lambda text: text)
    @patch("bot.database.get_effective_admin", return_value=(None, None))
    @patch("bot._is_dc_admin", return_value=False)
    def test_help_command_in_group_sends_private_with_note(self, _mock_admin, _mock_cfg, _mock_msgdata, mock_send, _mock_chat):
        mock_bot = self._bot()
        event = MagicMock()
        event.msg = self._msg("/help")
        bot.help_command(mock_bot, 1, event)
        mock_send.assert_called_once()
        self.assertEqual(mock_send.call_args[0][2], 555)
        self.assertIn("/help@uptime", mock_send.call_args[0][3])


if __name__ == '__main__':
    unittest.main()





class TestAbandonedChats(unittest.TestCase):
    def setUp(self):
        database.close_db()
        database.DB_PATH = TEST_DB
        database.init_db()
        self.sent = []
        self.addCleanup(patch.stopall)
        patch("bot.send_admin_notification", AsyncMock(side_effect=lambda t: self.sent.append(t))).start()
        bot.dc_bot_instance, bot.dc_accid = MagicMock(), 1

    def tearDown(self):
        database.close_db()
        for f in (TEST_DB, TEST_DB + "-wal", TEST_DB + "-shm"):
            if os.path.exists(f):
                os.remove(f)

    def _rpc_chat(self, **fields):
        """Chat 77 gets these fields; every other chat is a normal group the bot is in."""
        def full_chat(accid, chat_id):
            chat = {"name": f"Chat {chat_id}", "chat_type": "Group", "self_in_group": True, "contact_ids": [10]}
            if chat_id == 77:
                chat.update(fields)
            return chat
        bot.dc_bot_instance.rpc.get_full_chat_by_id.side_effect = full_chat

    def test_chat_send_state(self):
        rpc_bot = MagicMock()
        rpc_bot.rpc.get_full_chat_by_id.return_value = {"name": "Ops", "chat_type": "Group", "self_in_group": False}
        self.assertEqual(bot.chat_send_state(rpc_bot, 1, 5), ("removed", "Ops"))
        rpc_bot.rpc.get_full_chat_by_id.return_value = {"name": "Ann", "chat_type": "Single", "self_in_group": True, "contact_ids": [10]}
        rpc_bot.rpc.get_contact.return_value = {"is_blocked": True}
        self.assertEqual(bot.chat_send_state(rpc_bot, 1, 5), ("blocked", "Ann"))
        rpc_bot.rpc.get_contact.return_value = {"is_blocked": False}
        self.assertEqual(bot.chat_send_state(rpc_bot, 1, 5), ("ok", "Ann"))
        # what the core really reports for a normal 1:1 chat and an own channel: not "removed"
        rpc_bot.rpc.get_full_chat_by_id.return_value = {"name": "Ann", "chat_type": "Single", "self_in_group": False, "contact_ids": [10]}
        self.assertEqual(bot.chat_send_state(rpc_bot, 1, 5), ("ok", "Ann"))
        rpc_bot.rpc.get_full_chat_by_id.return_value = {"name": "News", "chat_type": "OutBroadcast", "self_in_group": False, "contact_ids": []}
        self.assertEqual(bot.chat_send_state(rpc_bot, 1, 5), ("ok", "News"))
        rpc_bot.rpc.get_full_chat_by_id.side_effect = Exception(
            "{'code': -1, 'message': 'Failed loading chat Chat#5 from database: Query returned no rows'}")
        self.assertEqual(bot.chat_send_state(rpc_bot, 1, 5)[0], "gone")
        rpc_bot.rpc.get_full_chat_by_id.side_effect = Exception("database is locked")
        self.assertIsNone(bot.chat_send_state(rpc_bot, 1, 5)[0])  # unknown: change nothing

    def test_pause_resume_and_delete(self):
        rid = database.add_resource(77, "https://a.example", "A", "http")
        other = database.add_resource(78, "https://b.example", "B", "http")
        inc = database.create_incident(77)
        now = int(time.time())

        self._rpc_chat(self_in_group=False)
        asyncio.run(bot.audit_abandoned_chats(now))
        self.assertEqual([r["id"] for r in database.get_all_resources()], [other])
        self.assertNotIn(inc, [i["id"] for i in database.get_all_active_incidents()])
        self.assertIn("Monitoring Paused", self.sent[0])
        self.assertIn("removed from the group", self.sent[0])
        self.assertEqual(database.get_monitored_chats()[77], now)

        # added back: resumes with its monitor
        self._rpc_chat(self_in_group=True)
        self.sent.clear()
        asyncio.run(bot.audit_abandoned_chats(now + 60))
        self.assertIn(rid, [r["id"] for r in database.get_all_resources()])
        self.assertTrue(any("Monitoring Resumed" in t for t in self.sent))

        # removed again and never added back: deleted after the grace period, not before
        self._rpc_chat(self_in_group=False)
        asyncio.run(bot.audit_abandoned_chats(now + 120))
        asyncio.run(bot.audit_abandoned_chats(now + 120 + bot.ABANDONED_CHAT_GRACE - 10))
        self.assertIsNotNone(database.get_resource_by_id(rid))
        self.sent.clear()
        asyncio.run(bot.audit_abandoned_chats(now + 120 + bot.ABANDONED_CHAT_GRACE))
        self.assertIsNone(database.get_resource_by_id(rid))
        self.assertNotIn(77, database.get_monitored_chats())
        self.assertTrue(any("Paused Monitors Deleted" in t for t in self.sent))

    def test_unknown_state_changes_nothing(self):
        database.add_resource(79, "https://c.example", "C", "http")
        bot.dc_bot_instance.rpc.get_full_chat_by_id.side_effect = Exception("database is locked")
        asyncio.run(bot.audit_abandoned_chats())
        self.assertEqual(len(database.get_all_resources()), 1)
        self.assertEqual(self.sent, [])


class TestAdminContact(unittest.TestCase):
    FP = "DFF2CAB1FEB7182F997C0A01466AA64DE33D8A39"
    SELF_FP = "D58B5E6C55482F94F9F5B84B6FB9FE3AD2658082"
    OTHER_FP = "9E1B0E5B8CB9CAE6A9D4F0D558C6D85CE9BD3041"

    def setUp(self):
        database.close_db()
        database.DB_PATH = TEST_DB
        database.init_db()
        database.set_config("admin_dc_email", "admin@example.org")
        database.set_config("admin_dc_fingerprint", self.FP)
        bot._admin_contact_cache.update(at=0.0, id=None)
        self.rpc_bot = MagicMock()
        contacts = {
            10: {"address": "admin@example.org", "is_key_contact": False},            # address-only
            11: {"address": "admin@example.org", "is_key_contact": True},             # other key
            12: {"address": "admin@example.org", "is_key_contact": True},             # the admin
        }
        self.rpc_bot.rpc.get_contact_ids.return_value = [10, 11, 12]
        self.rpc_bot.rpc.get_contact.side_effect = lambda acc, cid: contacts[cid]
        self.rpc_bot.rpc.get_chat_securejoin_qr_code.return_value = f"https://i.delta.chat/#{self.SELF_FP}&v=3&i=a&s=b"
        self.rpc_bot.rpc.get_contact_encryption_info.side_effect = lambda acc, cid: self._encinfo(
            self.FP if cid == 12 else self.OTHER_FP)
        self.rpc_bot.rpc.lookup_contact_id_by_addr.return_value = 10

    def _encinfo(self, contact_fp, name="Admin"):
        """get_contact_encryption_info() text in the core 2.66 format (no addresses)."""
        def grouped(fp):
            g = [fp[i:i + 4] for i in range(0, 40, 4)]
            return " ".join(g[:5]) + "\n" + " ".join(g[5:])
        return (f"Messages are end-to-end encrypted.\nFingerprints:\n\n"
                f"Me:\n{grouped(self.SELF_FP)}\n\n{name}:\n{grouped(contact_fp)}")

    def tearDown(self):
        bot._admin_contact_cache.update(at=0.0, id=None)
        database.close_db()
        for f in (TEST_DB, TEST_DB + "-wal", TEST_DB + "-shm"):
            if os.path.exists(f):
                os.remove(f)

    def test_key_contact_with_admin_fingerprint(self):
        self.assertEqual(bot._admin_contact_id(self.rpc_bot, 1), 12)

    def test_key_contact_under_another_address(self):
        # the admin's transport changed: the key contact has another address, only the fingerprint matches
        contacts = {
            10: {"address": "admin@example.org", "is_key_contact": False},
            13: {"address": "p3xjn215np@chat.example", "is_key_contact": True},
            14: {"address": "someone@chat.example", "is_key_contact": True},
        }
        self.rpc_bot.rpc.get_contact_ids.side_effect = lambda acc, flags, query: [10] if query else [10, 14, 13]
        self.rpc_bot.rpc.get_contact.side_effect = lambda acc, cid: contacts[cid]
        self.rpc_bot.rpc.get_contact_encryption_info.side_effect = lambda acc, cid: self._encinfo(
            self.FP if cid == 13 else self.OTHER_FP)
        self.assertEqual(bot._admin_contact_id(self.rpc_bot, 1), 13)

    def test_admin_fingerprint_in_a_name_is_not_the_admin(self):
        # Contact 11 named itself "x<admin fingerprint>x"; the old substring search picked it
        self.rpc_bot.rpc.get_contact_encryption_info.side_effect = lambda acc, cid: (
            self._encinfo(self.OTHER_FP, name=f"x{self.FP}x") if cid == 11 else self._encinfo(
                self.FP if cid == 12 else self.OTHER_FP))
        self.assertEqual(bot._admin_contact_id(self.rpc_bot, 1), 12)

    def test_fallback_to_address_lookup(self):
        self.rpc_bot.rpc.get_contact_ids.return_value = []
        self.assertEqual(bot._admin_contact_id(self.rpc_bot, 1), 10)

    def test_notification_moves_to_key_chat(self):
        database.set_config("admin_chat_id", "30")  # chat with the address-only contact
        self.rpc_bot.rpc.create_chat_by_contact_id.return_value = 31
        with patch.object(bot, "dc_bot_instance", self.rpc_bot), patch.object(bot, "dc_accid", 1), \
             patch.object(bot, "_dc_send_msg_with_stats") as send:
            asyncio.run(bot.send_admin_notification("hello"))
        self.assertEqual(send.call_args.args[2], 31)
        self.assertEqual(database.get_config("admin_chat_id"), "31")
