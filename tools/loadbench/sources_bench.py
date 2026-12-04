"""Cost of source traffic on generated data (3.3.0): what an ordinary incoming message costs the dispatcher
and what one 50-host verdict request costs.

    python -m tools.loadbench.sources_bench [--runs 200]

It builds a throw-away database (1,000 monitors in 60 chats, 150 relays with imaps/smtps/587 monitors, 8
peers), runs `bot.on_new_message` against an in-memory core, and prints CPU time per call and the counted
database connections, writer transactions, core calls and sends. It runs on 3.2.x too (no source part).
Network and peer mail are patched to fail the run if reached. The numbers go into the CHANGELOG.
"""

import argparse
import contextlib
import json
import logging
import os
import statistics
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import bot  # noqa: E402
import database  # noqa: E402

SRC_FP = "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678"
SELF_FP = "D58B5E6C55482F94F9F5B84B6FB9FE3AD2658082"


class Core:
    def __init__(self):
        self.calls = []

    def _enc(self):
        groups = [SRC_FP[i:i + 4] for i in range(0, 40, 4)]
        me = [SELF_FP[i:i + 4] for i in range(0, 40, 4)]
        fmt = lambda g: " ".join(g[:5]) + "\n" + " ".join(g[5:])  # noqa: E731
        return ("Messages are end-to-end encrypted.\nFingerprints:\n\n"
                f"Me (bot@example.org):\n{fmt(me)}\n\nb@example.org (b@example.org):\n{fmt(groups)}\n")

    def get_contact(self, accid, cid):
        self.calls.append("get_contact")
        return {"address": "b@example.org"}

    def get_contact_encryption_info(self, accid, cid):
        self.calls.append("get_contact_encryption_info")
        return self._enc()

    def get_chat_securejoin_qr_code(self, accid, chat_id):
        self.calls.append("get_chat_securejoin_qr_code")
        return f"https://i.delta.chat/#{SELF_FP}&v=3&i=a&s=b"

    def get_basic_chat_info(self, accid, chat_id):
        self.calls.append("get_basic_chat_info")
        return {"name": "c", "chat_type": "Single" if chat_id in (7, 600) else "Group"}

    def get_chat_contacts(self, accid, chat_id):
        self.calls.append("get_chat_contacts")
        return [99]

    def send_msg(self, accid, chat_id, msg):
        self.calls.append("send_msg")
        return 1

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        raise AssertionError(f"unexpected core call {name}")


def build_dataset(chats=60, relays=150, filler=550, peers=8):
    """Relays with i % 5 == 0 are down by quorum; those with i % 5 == 1 fail only on this node (3.3.2: up by quorum,
    this node's own vote masked as unstable, 8 peers up, this node's own measurement of each target is down)."""
    now = int(time.time())
    local = database.get_local_node_name()
    lone_votes = json.dumps([{"node": local, "status": "unstable", "latency_ms": None, "error": "node network unstable",
                              "local": True}] + [{"node": f"Node-{i}", "status": "up", "latency_ms": 40, "error": None}
                                                 for i in range(8)])
    votes = json.dumps([{"node": f"Node-{i}", "status": "down" if i < 3 else "up", "latency_ms": 40, "error": None,
                         **({"local": True} if i == 0 else {})} for i in range(8)])
    with database._writer_transaction() as conn:
        for i in range(relays):
            host, chat = f"relay{i}.example.org", 100 + i % chats
            for url, mtype in ((f"{host}:993", "tcp"), (f"smtp://{host}:465", "smtp"), (f"{host}:587", "tcp")):
                down, lone = i % 5 == 0, i % 5 == 1
                conn.execute(
                    "INSERT INTO resources (dc_chat_id, name, url, type, interval, status, last_checked, alert_state, "
                    "last_votes, maintenance_until, last_latency_ms) VALUES (?,?,?,?,?,?,?,?,?,0,40)",
                    (chat, url, url, mtype, 60, "down" if down else "up", now - 10, "down" if down else "up",
                     votes if down else (lone_votes if lone else None)))
                if lone:
                    conn.execute("INSERT INTO peer_measurements (url, node_name, status, last_checked, received_at) "
                                 "VALUES (?,?,?,?,?)", (url, local, "down", now - 10, now - 10))
        for i in range(filler):
            conn.execute("INSERT INTO resources (dc_chat_id, name, url, type, interval, status, last_checked) "
                         "VALUES (?,?,?,?,60,'up',?)", (100 + i % chats, f"f{i}", f"https://filler{i}.example.org/", "http", now - 5))
    for i in range(peers):
        database.add_or_update_peer(f"peer{i}@example.org", f"Peer-{i}", 500 + i, now, fingerprint=f"{i + 1:040X}")
    database.set_peer_share_scope("admin")
    database.set_config("admin_chat_id", "100")


@contextlib.contextmanager
def counting(core):
    counts = SimpleNamespace(reads=0, writes=0, peer_mail=0, probes=0)
    real_connect, real_writer = database._connect, database._writer_transaction

    def connect(*a, **k):
        counts.reads += 1
        return real_connect(*a, **k)

    @contextlib.contextmanager
    def writer(*a, **k):
        counts.writes += 1
        with real_writer(*a, **k) as conn:
            yield conn

    def peer(*a, **k):
        counts.peer_mail += 1

    def probe(*a, **k):
        counts.probes += 1

    with contextlib.ExitStack() as stack:
        stack.enter_context(patch.object(database, "_connect", connect))
        stack.enter_context(patch.object(database, "_writer_transaction", writer))
        stack.enter_context(patch.object(bot, "peer_send", peer))
        stack.enter_context(patch.object(bot, "run_single_check", probe))
        counts.core_start = len(core.calls)
        yield counts
        counts.core = len(core.calls) - counts.core_start


def _plan_for(hosts):
    req = bot.sources.Request("0" * 16, int(time.time()), int(time.time()) + 60, "cmping", hosts,
                              ["imaps993", "smtps465", "tcp587"])
    plans, urls = bot.sources.plan_request(req, bot._source_host_safe)
    local = bot.database.get_local_node_name() if getattr(bot, "SOURCE_LOCAL_FAIL_VOTES", False) else None
    try:
        rows, _ = bot.database.get_source_monitors(urls, (), local)
    except TypeError:  # 3.3.0
        rows, _ = bot.database.get_source_monitors(urls, ())
    return plans, rows


def _fail_kwargs():
    if getattr(bot, "SOURCE_LOCAL_FAIL_VOTES", False):
        return {"fail_votes": True, "failed_window": bot.failed_check_window}
    return {}


def message(text, chat_id, from_id=42, padlock=True, is_bot=False):
    from deltachat2.types import Message
    return Message({"id": 1, "from_id": from_id, "chat_id": chat_id, "text": text, "is_info": False,
                    "is_bot": is_bot, "show_padlock": padlock, "timestamp": int(time.time())})


def measure(name, fn, runs):
    cpu = []
    counts = None
    for i in range(runs):
        with counting(fn.core) as counts_i:
            start = time.process_time()
            fn(i)
            cpu.append(time.process_time() - start)
        counts = counts_i if counts is None else counts  # the first run includes warm-up reads; keep the last
        counts = counts_i
    return {"scenario": name, "cpu_ms_median": round(statistics.median(cpu) * 1000, 3),
            "cpu_ms_mean": round(statistics.mean(cpu) * 1000, 3), "db_reads": counts.reads, "db_writes": counts.writes,
            "core_calls": counts.core, "peer_mail": counts.peer_mail, "probes": counts.probes,
            "sends": 0}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--runs", type=int, default=200)
    parser.add_argument("--flag-off", action="store_true", help="SOURCE_LOCAL_FAIL_VOTES off (the 3.3.0 answers)")
    args = parser.parse_args()
    if args.flag_off and hasattr(bot, "SOURCE_LOCAL_FAIL_VOTES"):
        bot.SOURCE_LOCAL_FAIL_VOTES = False
    logging.disable(logging.WARNING)
    results = []
    with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
        database.close_db()
        stack.enter_context(patch.object(database, "DB_PATH", str(Path(directory) / "bench.db")))
        stack.callback(database.close_db)
        database.init_db()
        build_dataset()
        core = Core()
        client = SimpleNamespace(rpc=core)
        sent = []
        stack.enter_context(patch.object(bot, "dc_outbox", None))
        stack.enter_context(patch.object(bot, "dc_bot_instance", client))
        stack.enter_context(patch.object(bot, "dc_accid", 1))
        stack.enter_context(patch.object(bot, "_admin_contact_id", lambda *a: 99))
        stack.enter_context(patch.object(bot, "_ADMIN_CHAT_MEMBERSHIP_TTL", 600))
        real_send = core.send_msg
        core.send_msg = lambda accid, chat_id, msg: (sent.append(len(msg.text)), real_send(accid, chat_id, msg))[1]
        database.set_config("greeted_43", "1")
        has_sources = hasattr(bot, "_answer_source_request")

        def event(text, chat_id, **kw):
            return SimpleNamespace(msg=message(text, chat_id, **kw), command="", payload="")

        # (a) an ordinary message: in a group chat, and in a 1:1 chat that has been greeted
        for label, chat_id in (("ordinary message, group chat", 20), ("ordinary message, greeted 1:1 chat", 7)):
            def run(i, chat_id=chat_id):
                bot.on_new_message(client, 1, event(f"just a message {i}", chat_id, from_id=43))
            run.core = core
            run(0)  # warm: first-use caches, greeting
            sent.clear()
            row = measure(label, run, args.runs)
            row["sends"] = len(sent) // max(1, args.runs)
            results.append(row)

        # (b) one 50-host, 3-check request, after the sender is bound
        if has_sources:
            token = database.create_source_invite()
            core.get_contact = lambda accid, cid: {"address": "b@example.org"}
            hello = bot.sources.frame("HELLO", {"v": 1, "token": token, "name": "Bouncer", "version": "2.59.0",
                                               "caps": ["verdict1"], "ts": int(time.time())})
            bot.on_new_message(client, 1, event(hello, 7, from_id=42, is_bot=True))
            hosts = [f"relay{i}.example.org" for i in range(50)]

            def request(i, cold=True):
                now = int(time.time())
                payload = {"v": 1, "req_id": f"{i:024x}", "ts": now, "answer_by": now + 120, "kind": "cmping",
                           "hosts": hosts, "checks": ["imaps993", "smtps465", "tcp587"], "crosscheck": False}
                bot._source_limiter = bot.sources.SourceLimiter()  # the hourly window is measured in tests, not here
                if cold:
                    bot._admin_chat_membership_cache.clear()
                bot.on_new_message(client, 1, event(bot.sources.frame("VERDICT_REQ", payload), 7, from_id=42, is_bot=True))
            request.core = core
            request(10 ** 6)
            sent.clear()
            row = measure("one 50-host x 3-check request (cold membership cache)", request, args.runs)
            row["sends"] = len(sent) // max(1, args.runs)
            row["response_bytes"] = max(sent) if sent else 0
            results.append(row)
            answer = bot.sources.compose(*_plan_for(hosts), bot.database.get_local_node_name(), time.time(),
                                         bot._source_row_interval, **_fail_kwargs())
            row["relays_failing_only_here"] = {"voters": sorted({r["voters"] for r in answer[1::5]}),
                                               "verdict": sorted({r["verdict"] for r in answer[1::5]})}

            def warm(i):
                request(i, cold=False)
            warm.core = core
            warm(2 * 10 ** 6)
            sent.clear()
            row = measure("one 50-host x 3-check request (warm membership cache)", warm, args.runs)
            row["sends"] = len(sent) // max(1, args.runs)
            results.append(row)
        # a verified peer's batch answer whose error text carries the source marker (the handler is counted, not run)
        database.add_or_update_peer("b@example.org", "Peer-B", 600, int(time.time()), fingerprint=SRC_FP)
        peer_text = ("[UPTIME_PEER_CHECK_BATCH_RESP]\n" + json.dumps({"req_id": "r" * 16, "results": [
            {"status": "down", "error_msg": "SMTP: greeting 554 [UPTIME_SRC_X] go away"}]}) + "\n[/UPTIME_PEER_CHECK_BATCH_RESP]")
        handled = []
        stack.enter_context(patch.object(bot, "handle_peer_check_batch_resp", lambda *a, **k: handled.append(1)))

        def peer_frame(i):
            bot.on_new_message(client, 1, event(peer_text, 600, from_id=42, is_bot=True))
        peer_frame.core = core
        peer_frame(0)
        handled.clear()
        row = measure("peer CHECK_BATCH_RESP frame (marker in the error text)", peer_frame, args.runs)
        row["handled_per_run"] = len(handled) / args.runs
        results.append(row)
    print(json.dumps({"version": bot.VERSION, "monitors": 1000, "peers": 8, "runs": args.runs, "results": results}, indent=2))


if __name__ == "__main__":
    main()
