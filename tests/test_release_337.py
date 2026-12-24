"""3.3.7: peer and sync mails are read as whole frames. The wire format is the one of 3.3.6."""
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import bot
import database

PEER = {"email": "peer@example.org", "node_name": "Peer", "fingerprint": None}
KINDS = ("HELLO", "HELLO_ACK", "CHECK_REQ", "CHECK_RESP", "CHECK_BATCH_REQ", "CHECK_BATCH_RESP", "METRICS")
# Strings a payload may carry: every marker, opening and closing.
QUOTED = "".join(f"[UPTIME_PEER_{k}]{{}}[/UPTIME_PEER_{k}]" for k in KINDS) + "[UPTIME_BOT_SYNC_DATA][][/UPTIME_BOT_SYNC_DATA]"


def released_frame(tag, value):
    """A frame as 3.3.6 and older write it: plain json.dumps."""
    return f"[{tag}]\n{json.dumps(value)}\n[/{tag}]"


def released_read(tag, text):
    """The payload as 3.3.6 and older cut it out."""
    start, end = f"[{tag}]", f"[/{tag}]"
    return json.loads(text[text.find(start) + len(start):text.find(end)].strip())


class FrameCase(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        database.close_db()
        self.enterContext(patch.object(database, "DB_PATH", str(Path(directory) / "uptime.db")))
        self.addCleanup(database.close_db)
        database.init_db()
        self.client = MagicMock()
        self.client.rpc.get_basic_chat_info.return_value = {"chat_type": "Single"}
        self.enterContext(patch.object(bot, "dc_outbox", None))
        self.enterContext(patch.object(bot, "_get_verified_peer_for_msg", return_value=(PEER, PEER["email"])))
        self.enterContext(patch.object(bot, "_is_trusted_peer_msg", return_value=True))
        self.enterContext(patch.object(bot, "_get_self_addr", return_value="self@example.org"))
        self.enterContext(patch.object(bot, "_record_peer_activity"))
        self.enterContext(patch.object(bot, "peer_send"))
        self.enterContext(patch.object(database, "add_or_update_peer"))
        self.enterContext(patch.object(database, "get_config", return_value="1"))  # no greeting
        self.got = []

        def payload_of(kind, position):
            return lambda *args, **kwargs: self.got.append((kind, args[position]))

        self.enterContext(patch.object(bot, "_note_peer_announcement",
                                       side_effect=lambda peer, data, **kw: self.got.append(("HELLO*", data))))
        for kind, name in (("CHECK_REQ", "handle_peer_check_req"), ("CHECK_RESP", "handle_peer_check_resp"),
                           ("CHECK_BATCH_REQ", "handle_peer_check_batch_req"),
                           ("CHECK_BATCH_RESP", "handle_peer_check_batch_resp")):
            self.enterContext(patch.object(bot, name, side_effect=payload_of(kind, 4)))
        self.enterContext(patch.object(bot, "handle_peer_metrics",
                                       side_effect=lambda *a, **kw: self.got.append(("METRICS", json.loads(a[4])))))
        self.added = []
        self.enterContext(patch.object(database, "add_resource",
                                       side_effect=lambda *a, **kw: self.added.append((a[1], a[2])) or 1))

    def receive(self, text):
        self.got.clear()
        self.added.clear()
        msg = SimpleNamespace(text=text, chat_id=7, from_id=42, is_info=False)
        bot.on_new_message(self.client, 1, SimpleNamespace(msg=msg))
        return self.got


class TestOuterMarkers(FrameCase):
    def test_every_kind_keeps_its_payload(self):
        value = {"req_id": "r1", "error_msg": QUOTED}
        for kind in KINDS:
            with self.subTest(kind=kind):
                expected = "HELLO*" if kind.startswith("HELLO") else kind
                self.assertEqual(self.receive(released_frame(f"UPTIME_PEER_{kind}", value)), [(expected, value)])
                self.assertEqual(self.added, [])

    def test_only_whole_frames(self):
        for kind in KINDS:
            frame = released_frame(f"UPTIME_PEER_{kind}", {"req_id": "r1"})
            for text in ("Note: " + frame, frame + " (note)", f"Note:\n{frame}\nend", frame[:-1]):
                with self.subTest(kind=kind, text=text):
                    self.assertEqual(self.receive(text), [])
                    self.assertIsNone(bot._peer_message_kind(text))

    def test_only_whole_sync_blocks(self):
        block = released_frame("UPTIME_BOT_SYNC_DATA", [{"url": "https://example.org", "type": "http"}])
        for text in ("Note: " + block, block + " (note)", f"Note:\n{block}",
                     f"{bot.SYNC_HEADER}\n{block} (note)", f"{bot.SYNC_HEADER}\nno block [/UPTIME_BOT_SYNC_DATA]"):
            with self.subTest(text=text):
                self.receive(text)
                self.assertEqual(self.added, [])
        self.receive(block)
        self.assertEqual(self.added, [("https://example.org", "https://example.org")])


class TestOutgoingFrames(FrameCase):
    def test_peer_mail_reads_the_same_on_released_nodes(self):
        value = {"node_name": "Local", "error_msg": QUOTED, "path": "a\\[UPTIME_ [/UPTIME_ 😀"}
        for kind in KINDS:
            tag = f"UPTIME_PEER_{kind}"
            with self.subTest(kind=kind), patch.object(bot, "_dc_send_msg_with_stats") as send:
                peer = bot._PeerDestination(self.client, 1, 7)
                bot._send_peer_mail(peer, kind, value, priority=0, expires_in=None, label="t", key=None,
                                    mail_kind="peer_other", after_send=None, before_send=None, should_send=None)
                text = send.call_args.args[3].text
                self.assertEqual(text.count("[UPTIME_"), 1)
                self.assertEqual(text.count("[/UPTIME_"), 1)
                self.assertEqual(released_read(tag, text), value)
                self.assertEqual(self.receive(text), [("HELLO*" if kind.startswith("HELLO") else kind, value)])


class TestSyncReply(FrameCase):
    URL = "https://example.org/?q=[UPTIME_BOT_SYNC_DATA][/UPTIME_BOT_SYNC_DATA]"
    NAME = "[UPTIME_PEER_HELLO]{}[/UPTIME_PEER_HELLO]\n[UPTIME_BOT_SYNC_DATA]"
    ITEMS = [{"url": URL, "name": NAME, "type": "http", "interval": 60}]

    def reply(self):
        self.client.rpc.get_basic_chat_info.return_value = {"chat_type": "Group"}
        msg = SimpleNamespace(text="/sync", chat_id=7, from_id=42, is_info=False)
        with patch.object(database, "get_resources", return_value=self.ITEMS), \
             patch.object(bot, "_is_dc_admin", return_value=True), \
             patch.object(bot, "_dc_send_msg_with_stats") as send:
            bot.sync_command(self.client, 1, SimpleNamespace(msg=msg, command="/sync", payload=""))
        return send.call_args.args[3].text

    def test_released_nodes_read_the_list(self):
        self.assertEqual(released_read("UPTIME_BOT_SYNC_DATA", self.reply()), self.ITEMS)

    def test_reply_is_read_back(self):
        kind, body = bot._peer_frame(self.reply())
        self.assertEqual((kind, json.loads(body)), ("BOT_SYNC_DATA", self.ITEMS))

    def test_released_reply_is_read(self):
        # 3.3.6: the list lines and the JSON are both written as they are
        text = (f"{bot.SYNC_HEADER}\nHere are the resources monitored by this bot instance:\n\n"
                f"• `{self.URL}` ({self.NAME}) [HTTP]\n\n" + released_frame("UPTIME_BOT_SYNC_DATA", self.ITEMS))
        self.assertEqual(self.receive(text), [])
        self.assertEqual(len(self.added), 1)
        kind, body = bot._peer_frame(text)
        self.assertEqual((kind, json.loads(body)), ("BOT_SYNC_DATA", self.ITEMS))


if __name__ == "__main__":
    unittest.main()
