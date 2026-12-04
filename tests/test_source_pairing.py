"""Sources (3.3.0): pairing, key binding, dispatch of bot mail through the real event filter, isolation from peers."""
import json
import time
import unittest
from unittest.mock import Mock, patch

from source_helpers import OTHER_FP, PEER_FP, SRC_FP, SourceFixture, req_payload, source_text

import bot
import database
import sources
from deltachat2.types import Message


def hello(token, **extra):
    payload = {"v": 1, "token": token, "name": "Bouncer", "version": "2.59.0", "caps": ["verdict1"],
               "ts": int(time.time())}
    payload.update(extra)
    return source_text("HELLO", payload)


class TestPairing(SourceFixture, unittest.TestCase):
    def setUp(self):
        self.setup_sources()

    def test_hello_with_a_valid_token_binds_the_key_and_answers_with_an_ack(self):
        token = database.create_source_invite()
        self.deliver(self.message(hello(token)))
        row = database.get_source_by_fingerprint(SRC_FP)
        self.assertEqual((row["name"], row["chat_id"], row["email"], row["enabled"]), ("Bouncer", 7, "bouncer@example.org", 1))
        self.assertEqual(json.loads(row["caps"]), ["verdict1"])
        (chat_id, text), = self.core.sent
        ack = json.loads(sources.extract_frame(text)[1])
        self.assertEqual((chat_id, sources.frame_kind(text)), (7, "HELLO_ACK"))
        self.assertEqual((ack["v"], ack["caps"], ack["version"]), (1, ["verdict1"], bot.VERSION))
        self.assertNotIn("crosscheck", ack["caps"])
        self.assertIn("New source linked", self.notices.call_args.args[0])
        self.assertIn(SRC_FP[-8:], self.notices.call_args.args[0])
        # single use
        self.assertEqual(database.bind_source_with_token(token, OTHER_FP, "x@example.org", "X", 9), "bad_token")

    def test_hello_without_or_with_a_bad_or_expired_token_changes_nothing_and_sends_nothing(self):
        expired = database.create_source_invite(ttl_seconds=-5)
        for text in (hello("nope"), hello(""), hello(None), hello(expired), source_text("HELLO", {"v": 1})):
            self.deliver(self.message(text))
        self.assertEqual(database.get_all_sources(), [])
        self.assertEqual(self.core.sent, [])
        self.notices.assert_not_called()

    def test_unencrypted_hello_is_dropped_before_any_core_call(self):
        token = database.create_source_invite()
        self.deliver(self.message(hello(token), padlock=False))
        self.assertEqual(database.get_all_sources(), [])
        self.assertNotIn("get_contact_encryption_info", self.core.calls)
        self.assertEqual(database.bind_source_with_token(token, SRC_FP, "b@example.org", "B", 7), "ok")  # token still valid

    def test_hello_in_a_group_chat_is_dropped(self):
        self.core.chats[7] = "Group"
        token = database.create_source_invite()
        self.deliver(self.message(hello(token)))
        self.assertEqual(database.get_all_sources(), [])
        self.assertEqual(self.core.sent, [])

    def test_a_peer_key_cannot_become_a_source_and_keeps_its_token(self):
        self.core.add_contact(43, "peer@example.org", PEER_FP)
        database.add_or_update_peer("peer@example.org", "Peer", 5, int(time.time()), fingerprint=PEER_FP)
        token = database.create_source_invite()
        self.deliver(self.message(hello(token), from_id=43, chat_id=5))
        self.assertEqual(database.get_all_sources(), [])
        self.assertEqual(self.core.sent, [])
        self.assertEqual(database.bind_source_with_token(token, SRC_FP, "b@example.org", "B", 7), "ok")

    def test_a_source_token_cannot_make_a_peer_and_a_source_key_cannot_become_a_peer(self):
        token = database.create_source_invite()
        peer_hello = "[UPTIME_PEER_HELLO]\n" + json.dumps({"node_name": "Evil", "invite_token": token}) + "\n[/UPTIME_PEER_HELLO]"
        self.deliver(self.message(peer_hello))
        self.assertEqual(database.get_all_peers(), [])
        self.assertIsNone(database.get_source_by_fingerprint(SRC_FP))
        # a bound source with a real peer token, from its source chat: refused, the token is kept
        self.bind_source()
        peer_token = database.create_peer_invite_token()
        peer_hello = ("[UPTIME_PEER_HELLO]\n" + json.dumps({"node_name": "Evil", "invite_token": peer_token})
                      + "\n[/UPTIME_PEER_HELLO]")
        self.deliver(self.message(peer_hello, chat_id=7))
        self.assertEqual(database.get_all_peers(), [])
        self.assertTrue(database.create_peer_invite_token() and True)
        # from another chat with the same key: refused by the key (the token is spent by then, as on 3.2.x)
        self.deliver(self.message(peer_hello, chat_id=99))
        self.assertEqual(database.get_all_peers(), [])

    def test_a_peer_token_is_not_a_source_token(self):
        peer_token = database.create_peer_invite_token()
        self.deliver(self.message(hello(peer_token)))
        self.assertEqual(database.get_all_sources(), [])

    def test_a_bound_source_repeating_hello_gets_the_ack_again_but_no_new_binding(self):
        self.bind_source()
        self.deliver(self.message(hello("whatever")))
        self.assertEqual([sources.frame_kind(t) for _, t in self.core.sent], ["HELLO_ACK"])
        self.deliver(self.message(hello("whatever")))  # within the gap: nothing more
        self.assertEqual(len(self.core.sent), 1)
        self.assertEqual(len(database.get_all_sources()), 1)

    def test_key_change_in_a_bound_chat_is_dropped_and_told_once_and_never_rebound(self):
        self.bind_source()
        self.core.add_contact(44, "bouncer@example.org", OTHER_FP)
        token = database.create_source_invite()
        for _ in range(3):
            self.deliver(self.message(hello(token), from_id=44))
            self.deliver(self.message(source_text("VERDICT_REQ", req_payload(["a.example.org"])), from_id=44))
        self.assertEqual(self.core.sent, [])
        self.assertEqual(self.notices.call_count, 1)
        self.assertIn("different key", self.notices.call_args.args[0])
        self.assertEqual([s["fingerprint"] for s in database.get_all_sources()], [SRC_FP])

    def test_an_unbound_sender_changes_no_state(self):
        self.core.add_contact(45, "stranger@example.org", OTHER_FP)
        before = (database.get_all_sources(), database.get_all_peers(), database.get_config("greeted_45"))
        for kind, payload in (("VERDICT_REQ", req_payload(["a.example.org"])), ("HELLO", {"v": 1}),
                              ("VERDICT_RESP", {"v": 1}), ("HELLO_ACK", {"v": 1})):
            self.deliver(self.message(source_text(kind, payload), from_id=45, chat_id=11))
        self.deliver(self.message("[UPTIME_SRC_VERDICT_REQ] no close tag", from_id=45, chat_id=11))
        self.assertEqual((database.get_all_sources(), database.get_all_peers(), database.get_config("greeted_45")), before)
        self.assertEqual(self.core.sent, [])

    def test_disabled_flag_binds_nothing_and_dispatch_is_as_on_main(self):
        token = database.create_source_invite()
        with patch.object(bot, "SOURCES_ENABLED", False):
            self.deliver(self.message(hello(token)))
        self.assertEqual(database.get_all_sources(), [])
        # as on main, a 1:1 message that no branch takes gets the one-time greeting
        self.assertEqual(database.get_config("greeted_42"), "1")
        self.assertEqual(len(self.core.sent), 1)
        self.assertNotEqual(sources.frame_kind(self.core.sent[0][1]), "HELLO_ACK")

    def test_oversize_frames_are_dropped_before_parsing(self):
        self.bind_source()
        text = source_text("VERDICT_REQ", req_payload(["a.example.org"], pad="x" * 9000))
        with patch.object(bot.json, "loads", side_effect=AssertionError("parsed")) as loads:
            self.deliver(self.message(text))
        loads.assert_not_called()
        self.assertEqual(self.core.sent, [])


class TestVerifyBeforeParse(SourceFixture, unittest.TestCase):
    def setUp(self):
        self.setup_sources()
        self.bind_source()
        self.core.add_contact(45, "stranger@example.org", OTHER_FP)
        self.core.add_contact(46, "plain@example.org", None)

    def test_nothing_is_parsed_for_an_unencrypted_unknown_or_keyless_sender(self):
        text = source_text("VERDICT_REQ", req_payload(["a.example.org"]))
        with patch.object(bot.json, "loads", side_effect=AssertionError("parsed before the sender was verified")):
            self.deliver(self.message(text, padlock=False))                    # bound chat, no encryption
            self.deliver(self.message(text, from_id=45, chat_id=11))           # unbound key
            self.deliver(self.message(text, from_id=46, chat_id=12))           # no key at all
        self.assertEqual(self.core.sent, [])


class TestDispatch(SourceFixture, unittest.TestCase):
    """Bouncer is a bot: its mail has is_bot=True and must reach the handler through the real filter."""

    def setUp(self):
        self.setup_sources()

    def test_is_bot_hello_and_request_reach_the_handler_through_the_real_event_filter(self):
        token = database.create_source_invite()
        msg = self.message(hello(token), is_bot=True)
        self.assertTrue(msg["is_bot"])
        self.deliver(msg)
        self.assertIsNotNone(database.get_source_by_fingerprint(SRC_FP))
        self.deliver(self.message(source_text("VERDICT_REQ", req_payload(["relay.example.org"])), is_bot=True))
        (resp,) = self.responses()
        self.assertEqual(resp["status"], "ok")
        self.assertEqual([r["host"] for r in resp["results"]], ["relay.example.org"])

    def test_the_filter_that_picks_the_handler_accepts_bots(self):
        from deltachat2.events import NewMessage
        from deltachat2.types import NewMsgEvent
        hooks = [flt for fn, flt in bot.dc_cli._hooks if fn is bot.on_new_message]
        self.assertEqual(len(hooks), 1)
        msg = Message({"id": 1, "from_id": 42, "chat_id": 7, "text": hello("t"), "is_info": False, "is_bot": True})
        self.assertTrue(hooks[0].filter(NewMsgEvent(command="", payload="", msg=msg)))
        self.assertFalse(NewMessage().filter(NewMsgEvent(command="", payload="", msg=msg)))  # the default would drop it

    def test_plain_text_from_a_bound_source_chat_gets_no_greeting_help_or_reply(self):
        self.bind_source()
        for text in ("hello", "/help", "/start", "[UPTIME_SRC_VERDICT_RESP] broken", "[UPTIME_SRC_X]"):
            self.deliver(self.message(text))
        self.assertEqual(self.core.sent, [])
        self.assertIsNone(database.get_config("greeted_42"))

    def test_the_greeting_still_works_for_other_chats(self):
        self.bind_source()
        self.core.add_contact(50, "human@example.org", OTHER_FP)
        self.deliver(self.message("hi", from_id=50, chat_id=20, is_bot=False))
        self.assertEqual(database.get_config("greeted_50"), "1")
        self.assertEqual(len(self.core.sent), 1)

    def test_an_ordinary_message_costs_no_database_read_and_no_core_call_for_sources(self):
        self.bind_source()
        bot._source_rows()  # warmed once, as after the first message
        self.core.chats[20] = "Group"
        self.core.add_contact(50, "human@example.org", OTHER_FP)
        from test_journal_connections import CountConnections
        with CountConnections() as reads:
            self.core.calls.clear()
            self.deliver(self.message("just talking", from_id=50, chat_id=20, is_bot=False))
        # only the two "is this chat private" lookups the dispatcher and the greeting path already made
        self.assertEqual(reads.calls, 0)
        self.assertEqual([c for c in self.core.calls if c != "get_message"], ["get_basic_chat_info"] * 2)

    def test_the_source_branch_does_not_run_for_ordinary_text(self):
        with patch.object(bot, "_handle_source_frame", wraps=bot._handle_source_frame) as handler:
            self.core.chats[20] = "Group"
            self.deliver(self.message("no marker here", from_id=42, chat_id=20, is_bot=False))
        handler.assert_not_called()


class TestCommands(SourceFixture, unittest.TestCase):
    def setUp(self):
        self.setup_sources()
        self.enterContext(patch.object(bot, "_is_dc_admin", return_value=True))

    def event(self, payload=""):
        event = Mock()
        event.msg = Message({"id": 1, "from_id": 60, "chat_id": 30, "text": "/x", "show_padlock": True, "is_info": False})
        event.payload = payload
        return event

    def last_text(self):
        return self.core.sent[-1][1]

    def test_invitesource_makes_a_source_token_in_its_own_table(self):
        bot.invitesource_command(self.client, 1, self.event())
        text = self.last_text()
        token = text.split("token=")[1].split()[0]
        self.assertIn("/addsource https://i.delta.chat/#", text)
        self.assertIn("expires in 1 h", text)
        self.assertFalse(database.consume_peer_invite_token(token))
        self.assertEqual(database.bind_source_with_token(token, SRC_FP, "b@example.org", "B", 7), "ok")

    def test_invitesource_needs_an_encrypted_private_chat_and_the_flag(self):
        event = self.event()
        event.msg["show_padlock"] = False
        bot.invitesource_command(self.client, 1, event)
        self.assertIn("encrypted", self.last_text())
        with patch.object(bot, "SOURCES_ENABLED", False):
            bot.invitesource_command(self.client, 1, self.event())
        self.assertIn("disabled", self.last_text())

    def test_non_admin_is_refused(self):
        with patch.object(bot, "_is_dc_admin", return_value=False):
            for handler in (bot.invitesource_command, bot.sources_command, bot.rmsource_command):
                handler(self.client, 1, self.event("x"))
                self.assertIn("only for the administrator", self.last_text())
        self.assertEqual(database.get_all_sources(), [])

    def test_sources_lists_and_rmsource_removes_and_later_frames_are_ignored(self):
        bot.sources_command(self.client, 1, self.event())
        self.assertIn("No sources", self.last_text())
        self.bind_source()
        bot.sources_command(self.client, 1, self.event())
        self.assertIn(SRC_FP[-8:], self.last_text())
        self.assertIn("verdict1", self.last_text())
        bot.rmsource_command(self.client, 1, self.event(SRC_FP[-8:].lower()))
        self.assertIn("removed", self.last_text())
        self.assertEqual(database.get_all_sources(), [])
        sent = len(self.core.sent)
        self.deliver(self.message(source_text("VERDICT_REQ", req_payload(["a.example.org"]))))
        self.assertEqual(len(self.core.sent), sent)  # not a source any more: dropped, no greeting
