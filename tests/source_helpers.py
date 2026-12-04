"""Shared fixture for the source (Bouncer) tests: a temporary database, a fake core, and the real
deltachat2 event filter and dispatcher, so a frame travels the way a bot's mail does."""
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import bot
import database
import sources

SELF_FP = "D58B5E6C55482F94F9F5B84B6FB9FE3AD2658082"
SRC_FP = "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678"
OTHER_FP = "9E1B0E5B8CB9CAE6A9D4F0D558C6D85CE9BD3041"
PEER_FP = "DEC0E8D11FC4686F2C715C56F8C9AD699BC19AD8"


def grouped(fp):
    groups = [fp[i:i + 4] for i in range(0, len(fp), 4)]
    return " ".join(groups[:5]) + "\n" + " ".join(groups[5:])


def encinfo(addr, fp):
    return ("Messages are end-to-end encrypted.\nFingerprints:\n\n"
            f"Me (uptimebot@example.org):\n{grouped(SELF_FP)}\n\n"
            f"{addr} ({addr}):\n{grouped(fp)}\n\nRelays:\n{addr}")


def req_payload(hosts, checks=("imaps993", "smtps465"), *, req_id=None, now=None, **extra):
    now = int(now if now is not None else time.time())
    payload = {"v": 1, "req_id": req_id or os.urandom(12).hex(), "ts": now, "answer_by": now + 120,
               "kind": "cmping", "hosts": list(hosts), "checks": list(checks), "crosscheck": False}
    payload.update(extra)
    return payload


def source_text(kind, payload):
    return sources.frame(kind, payload)


class FakeCore:
    """The bits of the Delta Chat RPC the source path uses, with a call counter."""

    def __init__(self):
        self.contacts = {}   # contact_id -> (address, fingerprint or None)
        self.chats = {}      # chat_id -> "Single" / "Group"
        self.messages = {}
        self.calls = []
        self.sent = []       # (chat_id, text)
        self.members = {}    # chat_id -> [contact ids]
        self.next_id = 1000

    def add_contact(self, contact_id, addr, fp):
        self.contacts[contact_id] = (addr, fp)

    def _count(self, name):
        self.calls.append(name)

    def get_contact(self, accid, cid):
        self._count("get_contact")
        return {"address": self.contacts[cid][0]}

    def get_contact_encryption_info(self, accid, cid):
        self._count("get_contact_encryption_info")
        addr, fp = self.contacts[cid]
        return encinfo(addr, fp) if fp else "No encryption."

    def get_chat_securejoin_qr_code(self, accid, chat_id):
        self._count("get_chat_securejoin_qr_code")
        return f"https://i.delta.chat/#{SELF_FP}&v=3&i=a&s=b"

    def get_basic_chat_info(self, accid, chat_id):
        self._count("get_basic_chat_info")
        return {"name": f"Chat {chat_id}", "chat_type": self.chats.get(chat_id, "Single")}

    def get_chat_contacts(self, accid, chat_id):
        self._count("get_chat_contacts")
        return self.members.get(chat_id, [])

    def send_msg(self, accid, chat_id, msg):
        self._count("send_msg")
        self.sent.append((chat_id, msg.text))
        self.next_id += 1
        return self.next_id

    def get_message(self, accid, msg_id):
        self._count("get_message")
        return self.messages[msg_id]

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)

        def unexpected(*args, **kwargs):
            self._count(name)
            return None
        return unexpected


class SourceFixture:
    """Mixin: temporary database and fake core; call self.setup_sources() in setUp."""

    def setup_sources(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        database.close_db()
        self.enterContext(patch.object(database, "DB_PATH", str(Path(directory) / "uptime.db")))
        self.addCleanup(database.close_db)
        database.init_db()
        self.core = FakeCore()
        self.core.add_contact(42, "bouncer@example.org", SRC_FP)
        self.client = SimpleNamespace(rpc=self.core)
        self.enterContext(patch.object(bot, "dc_outbox", None))  # sends go out inline
        self.enterContext(patch.object(bot, "dc_bot_instance", self.client))
        self.enterContext(patch.object(bot, "dc_accid", 1))
        self.enterContext(patch.object(bot, "SOURCES_ENABLED", True))
        self.enterContext(patch.object(bot, "_source_limiter", sources.SourceLimiter()))
        self.notices = Mock()
        self.enterContext(patch.object(bot, "_notify_admin_threadsafe", self.notices))
        bot._forget_sources()
        self.addCleanup(bot._forget_sources)
        bot._admin_chat_membership_cache.clear()
        bot._admin_contact_cache.update(at=0.0, id=None)
        self.enterContext(patch.object(bot.dc_fingerprint, "_self_fp_cache", type(bot.dc_fingerprint._self_fp_cache)()))

    def bind_source(self, fp=SRC_FP, chat_id=7, name="Bouncer"):
        token = database.create_source_invite()
        self.assertEqual(database.bind_source_with_token(token, fp, "bouncer@example.org", name, chat_id,
                                                         "2.59.0", ["verdict1"]), "ok")
        bot._forget_sources()
        bot._source_rows()  # as the bot does at start

    def message(self, text, *, msg_id=None, chat_id=7, from_id=42, padlock=True, is_bot=True):
        from deltachat2.types import Message
        self.core.next_id += 1
        msg_id = msg_id or self.core.next_id
        msg = Message({"id": msg_id, "from_id": from_id, "chat_id": chat_id, "text": text, "is_info": False,
                       "is_bot": is_bot, "show_padlock": padlock, "timestamp": int(time.time())})
        self.core.messages[msg_id] = msg
        return msg

    def deliver(self, msg):
        """Through the real deltachat2 Bot: its event filters pick the handlers, as for a real mail."""
        from deltachat2 import Bot
        real = Bot(self.core, hooks=bot.dc_cli._hooks)
        real._process_message(1, msg["id"])

    def responses(self, chat_id=None):
        out = []
        for cid, text in self.core.sent:
            kind = sources.frame_kind(text)
            if kind == "VERDICT_RESP" and (chat_id is None or cid == chat_id):
                out.append(json.loads(sources.extract_frame(text)[1]))
        return out


def put_monitor(chat_id, url, mtype, *, status="up", alert="up", age=10, votes=None, interval=60,
                maintenance=0, latency=40, last_checked="auto", name=None):
    """A monitor row in the state the check loop leaves it in (written directly: no checks run)."""
    last = int(time.time()) - age if last_checked == "auto" else last_checked
    with database._writer_transaction() as conn:
        conn.execute(
            "INSERT INTO resources (dc_chat_id, name, url, type, interval, status, last_checked, alert_state, last_votes, "
            "maintenance_until, last_latency_ms) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (chat_id, name or url, url, mtype, interval, status, last, alert,
             json.dumps(votes) if votes is not None else None, maintenance, latency))


def vote(node, status, latency=None, error=None, local=False):
    entry = {"node": node, "status": status, "latency_ms": latency, "error": error}
    if local:
        entry["local"] = True
    return entry
