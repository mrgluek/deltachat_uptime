"""Core 2.71 removed Message.show_padlock, BasicChat.is_encrypted and Contact.is_key_contact.
Payloads without these keys (2.71) and with them (2.66-2.70) must behave the same; an explicit False still means "no"."""
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from deltachat2._utils import AttrDict
from deltachat2.types import Message

import bot
import database
from source_helpers import SourceFixture

BASE_MSG = {"id": 1, "from_id": 42, "chat_id": 7, "text": "x", "is_info": False}


class TestHelpers(unittest.TestCase):
    def test_message_encrypted_defaults_to_true_only_when_the_key_is_absent(self):
        self.assertTrue(bot._msg_encrypted(Message(dict(BASE_MSG))))                          # 2.71
        self.assertTrue(bot._msg_encrypted(Message({**BASE_MSG, "show_padlock": True})))     # 2.66-2.70
        self.assertFalse(bot._msg_encrypted(Message({**BASE_MSG, "show_padlock": False})))
        self.assertFalse(bot._msg_encrypted(SimpleNamespace(show_padlock=False)))
        self.assertTrue(bot._msg_encrypted(SimpleNamespace()))

    def test_key_contact_defaults_to_true_only_when_the_key_is_absent(self):
        self.assertTrue(bot._is_key_contact(AttrDict({"id": 3, "address": "a@b"})))
        self.assertTrue(bot._is_key_contact({"address": "a@b", "is_key_contact": True}))
        self.assertFalse(bot._is_key_contact({"address": "a@b", "is_key_contact": False}))

    def test_private_peer_chat_without_is_encrypted(self):
        def chat(**kw):
            return AttrDict({"id": 5, "chat_type": "Single", "is_self_talk": False, "is_contact_request": False, **kw})
        rpc = Mock()
        client = SimpleNamespace(rpc=rpc)
        for payload, expected in ((chat(), True), (chat(is_encrypted=True), True), (chat(is_encrypted=False), False),
                                  (chat(chat_type="Group"), False)):
            rpc.get_basic_chat_info.return_value = payload
            self.assertIs(bot._peer_rt_chat_is_private(client, 1, 5), expected, payload)


class TestAdminContactWithoutKeyField(SourceFixture, unittest.TestCase):
    """The admin lookup by address and by fingerprint on a core that does not send is_key_contact."""
    FP = "DFF2CAB1FEB7182F997C0A01466AA64DE33D8A39"
    SELF_FP = "D58B5E6C55482F94F9F5B84B6FB9FE3AD2658082"
    OTHER_FP = "9E1B0E5B8CB9CAE6A9D4F0D558C6D85CE9BD3041"

    def setUp(self):
        self.setup_sources()  # temporary database, admin cache reset
        database.set_config("admin_dc_email", "admin@example.org")
        database.set_config("admin_dc_fingerprint", self.FP)
        self.rpc_bot = Mock()
        contacts = {12: AttrDict({"id": 12, "address": "admin@example.org"}),
                    11: AttrDict({"id": 11, "address": "admin@example.org"})}
        self.rpc_bot.rpc.get_contact_ids.return_value = [11, 12]
        self.rpc_bot.rpc.get_contact.side_effect = lambda acc, cid: contacts[cid]
        self.rpc_bot.rpc.get_chat_securejoin_qr_code.return_value = f"https://i.delta.chat/#{self.SELF_FP}&v=3&i=a&s=b"
        self.rpc_bot.rpc.get_contact_encryption_info.side_effect = lambda acc, cid: self._encinfo(
            self.FP if cid == 12 else self.OTHER_FP)

    def _encinfo(self, contact_fp, name="Admin"):
        """get_contact_encryption_info() text in the core 2.66 format."""
        def grouped(fp):
            g = [fp[i:i + 4] for i in range(0, 40, 4)]
            return " ".join(g[:5]) + "\n" + " ".join(g[5:])
        return (f"Messages are end-to-end encrypted.\nFingerprints:\n\n"
                f"Me:\n{grouped(self.SELF_FP)}\n\n{name}:\n{grouped(contact_fp)}")

    def test_found_by_fingerprint(self):
        self.assertEqual(bot._admin_contact_id(self.rpc_bot, 1), 12)

    def test_found_among_all_contacts_under_another_address(self):
        contacts = {13: AttrDict({"id": 13, "address": "p3xjn215np@chat.example"})}
        self.rpc_bot.rpc.get_contact_ids.side_effect = lambda acc, flags, query: [] if query else [13]
        self.rpc_bot.rpc.get_contact.side_effect = lambda acc, cid: contacts[cid]
        self.rpc_bot.rpc.get_contact_encryption_info.side_effect = lambda acc, cid: self._encinfo(self.FP)
        self.assertEqual(bot._admin_contact_id(self.rpc_bot, 1), 13)


class TestMessagesWithoutPadlock(SourceFixture, unittest.TestCase):
    """Through the real deltachat2 event filters, with a message as 2.71 sends it (no show_padlock)."""

    def setUp(self):
        self.setup_sources()
        self.enterContext(patch.object(bot, "_is_dc_admin", return_value=True))

    def event(self, **extra):
        event = Mock()
        event.msg = Message({"id": 1, "from_id": 60, "chat_id": 30, "text": "/x", "is_info": False, **extra})
        event.payload = ""
        return event

    def test_invitesource_accepts_a_message_without_the_key(self):
        bot.invitesource_command(self.client, 1, self.event())
        self.assertIn("/addsource https://i.delta.chat/#", self.core.sent[-1][1])

    def test_invitesource_accepts_a_message_with_the_key(self):
        bot.invitesource_command(self.client, 1, self.event(show_padlock=True))
        self.assertIn("/addsource https://i.delta.chat/#", self.core.sent[-1][1])

    def test_invitesource_still_refuses_an_explicitly_unencrypted_message(self):
        bot.invitesource_command(self.client, 1, self.event(show_padlock=False))
        self.assertIn("encrypted", self.core.sent[-1][1])
        self.assertNotIn("/addsource", self.core.sent[-1][1])


if __name__ == "__main__":
    unittest.main()
