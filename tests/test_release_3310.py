"""3.3.10: an HTTP(S) URL with an empty path and with "/" is one monitor target."""
import json
import unittest
from unittest.mock import MagicMock, patch

import bot
import database
from test_audit4_fixes import AuditCase

CHAT = 12


class RootSlashTests(AuditCase):
    def add(self, url, chat=CHAT, check_type="http"):
        return database.add_resource(chat, url, url, check_type)

    def urls(self):
        return [r["url"] for r in database.get_resources(CHAT)]

    def command(self, handler, payload):
        event = MagicMock()
        event.payload = payload
        event.msg.chat_id = CHAT
        event.msg.quote = None
        event.msg.text = payload
        with patch.object(bot, "_dc_send_msg_with_stats") as send, \
                patch.object(bot, "trigger_chat_incident_sync"), \
                patch.object(bot, "_monitor_sender", return_value=("", True)), \
                patch.object(bot, "is_safe_target_url", return_value=True), \
                patch.object(bot, "async_event_loop", None):
            getattr(handler, "__wrapped__", handler)(MagicMock(), 1, event)
        return "\n".join(call.args[3].text for call in send.call_args_list)

    def test_root_url_is_a_duplicate_in_both_orders(self):
        pairs = [
            ("https://a.example.org", "https://a.example.org/"),
            ("http://b.example.org/", "http://b.example.org"),
            ("https://c.example.org:8443", "https://c.example.org:8443/"),
            ("https://d.example.org?q=1", "https://d.example.org/?q=1"),
            ("https://[2001:db8::1]/", "https://[2001:db8::1]"),
        ]
        for first, second in pairs:
            with self.subTest(first=first):
                self.assertIsNotNone(self.add(first))
                self.assertIsNone(self.add(second))
                self.assertIn(first, self.urls())  # stored as written
                self.assertNotIn(second, self.urls())

    def test_other_differences_stay_distinct(self):
        for url in ("https://example.org", "http://example.org", "https://example.org:444/",
                    "https://www.example.org/", "https://example.org/?q=1", "https://example.org/?q=1/",
                    "https://example.org//", "https://example.org/a", "https://example.org/a/",
                    "https://example.org?next=/", "https://example.org?next="):
            with self.subTest(url=url):
                self.assertIsNotNone(self.add(url))
        self.assertIsNotNone(self.add("https://example.org/", chat=CHAT + 1))

    def test_non_http_targets_are_unchanged(self):
        for url in ("example.org", "smtp://example.org", "imaps://example.org", "example.org:443"):
            self.assertEqual(database.root_url_forms(url), (url, url))

    def test_add_command(self):
        with patch.object(bot, "fetch_html_title", return_value=None):
            self.command(bot.add_command, "https://example.org Site")
            reply = self.command(bot.add_command, "https://example.org/ Again")
        self.assertIn("already being monitored", reply)
        self.assertEqual(self.urls(), ["https://example.org"])

    def test_sync_data(self):
        self.add("https://example.org/")
        event = MagicMock()
        event.msg.chat_id = CHAT
        event.msg.text = "payload"
        items = [{"url": "https://example.org", "name": "x", "type": "http"}]
        with patch.object(bot, "_peer_frame", return_value=("", json.dumps(items))), \
                patch.object(bot, "_monitor_sender", return_value=("", True)), \
                patch.object(bot, "_dc_send_msg_with_stats"):
            getattr(bot._handle_sync_data, "__wrapped__", bot._handle_sync_data)(MagicMock(), 1, event)
        self.assertEqual(self.urls(), ["https://example.org/"])

    def test_keyword_and_remove_find_either_form(self):
        for stored, typed in (("https://example.org", "https://example.org/"),
                              ("https://example.org/", "https://example.org"),
                              ("https://example.org?q=1", "https://example.org/?q=1"),
                              ("https://example.org/?q=1", "https://example.org?q=1")):
            with self.subTest(stored=stored, typed=typed):
                res_id = self.add(stored)
                self.command(bot.keyword_command, f"{typed} word")
                self.assertEqual(database.get_resource_by_id(res_id)["expected_keyword"], "word")
                self.command(bot.remove_command, typed)
                self.assertEqual(self.urls(), [])


if __name__ == "__main__":
    unittest.main()
