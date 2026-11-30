"""Before/after numbers for the 3.1.0 audit fixes: database connections, core RPC calls, DNS lookups and CPU
time per pass, on a generated dataset (150 targets, 8 peers, 200 status-app chats, 1,000 addresses).

Run it in a checkout of 3.0.9 and of 3.1.0 (it uses only what both have):

    python -m tools.loadbench.release310
"""
import asyncio
import os
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import bot
import database

NOW = 1_800_000_000


class Meter:
    def __init__(self):
        self.connections = 0
        real = database._connect

        def counted(*args, **kwargs):
            self.connections += 1
            return real(*args, **kwargs)
        self.patch = patch.object(database, "_connect", counted)

    def __enter__(self):
        self.patch.start()
        self.cpu = time.process_time()
        return self

    def __exit__(self, *exc):
        self.cpu = time.process_time() - self.cpu
        self.patch.stop()


def row(name, value, unit=""):
    print(f"| {name} | {value}{unit} |")


def status_apps(chats=200, monitors=3, sent_ago=600):
    rpc = MagicMock()
    rpc.get_existing_msg_ids.side_effect = lambda acc, ids: list(ids)
    rpc.get_basic_chat_info.side_effect = lambda acc, chat: {"name": f"Chat {chat}"}
    rpc.get_chat_contacts.return_value = [1, 2, 3]
    client = MagicMock(rpc=rpc)
    for chat in range(1000, 1000 + chats):
        database.get_or_create_chat_token(chat)
        database.set_chat_report_app(chat, "on")
        for m in range(monitors):
            database.add_resource(chat, f"https://m{m}.chat{chat}.example.org/", f"M{m}", "http")
        state = bot.build_status_state(chat, chat_name=f"Chat {chat}")
        database.set_chat_webxdc(chat, chat * 10, bot.status_state_hash(state), NOW - sent_ago)
        database.set_chat_status_line(chat, chat * 10 + 1, bot._status_line_hash(bot.status_line_text(state)))
        for key, value in (("app_version", str(bot.WEBXDC_APP_VERSION)), ("posted_at", str(NOW - 3600)),
                           ("update_count", "5"), ("full_state_hash", bot.status_full_state_hash(state)),
                           ("chat_name", f"Chat {chat}"), ("dirty", "1"), ("clean", "1")):
            database.set_config(f"webxdc_{key}:{chat}", value)

    def one_pass(at):
        with patch.multiple(bot, dc_accid=1, dc_bot_instance=client, STATUS_REALTIME_CHATS=set()), \
             patch.object(bot, "queue_status_app"), patch("bot.time.time", return_value=at):
            asyncio.run(bot.push_status_apps())

    one_pass(NOW)  # after a start
    rpc.reset_mock()
    with Meter() as m:
        one_pass(NOW + 30)
    calls = sum(len(c) for c in (rpc.get_existing_msg_ids.call_args_list, rpc.get_basic_chat_info.call_args_list,
                                 rpc.get_chat_contacts.call_args_list))
    label = f"status apps, {chats} chats, last sent {sent_ago // 60} min ago"
    row(f"{label}: database connections per 30 s pass", m.connections)
    row(f"{label}: core RPC calls per 30 s pass", calls)
    row(f"{label}: CPU per pass", f"{m.cpu * 1000:.0f}", " ms")


def status_apps_old():
    """The same chats, last sent longer ago than the 30 min refresh period (nothing changes, so nothing is sent)."""
    status_apps(sent_ago=4000)


def status_apps_hour(chats=200, monitors=3, sent_ago=4000, minutes=61):
    """The same chats over an hour of 30 s passes: steady (median), average and peak per pass."""
    rpc = MagicMock()
    rpc.get_existing_msg_ids.side_effect = lambda acc, ids: list(ids)
    rpc.get_basic_chat_info.side_effect = lambda acc, chat: {"name": f"Chat {chat}"}
    rpc.get_chat_contacts.return_value = [1, 2, 3]
    client = MagicMock(rpc=rpc)
    for chat in range(1000, 1000 + chats):
        database.get_or_create_chat_token(chat)
        database.set_chat_report_app(chat, "on")
        for m in range(monitors):
            database.add_resource(chat, f"https://m{m}.chat{chat}.example.org/", f"M{m}", "http")
        state = bot.build_status_state(chat, chat_name=f"Chat {chat}")
        database.set_chat_webxdc(chat, chat * 10, bot.status_state_hash(state), NOW - sent_ago)
        database.set_chat_status_line(chat, chat * 10 + 1, bot._status_line_hash(bot.status_line_text(state)))
        for key, value in (("app_version", str(bot.WEBXDC_APP_VERSION)), ("posted_at", str(NOW - 3600)),
                           ("update_count", "5"), ("full_state_hash", bot.status_full_state_hash(state)),
                           ("chat_name", f"Chat {chat}"), ("dirty", "1"), ("clean", "1")):
            database.set_config(f"webxdc_{key}:{chat}", value)
    conns, calls = [], []
    for step in range(minutes * 2):
        rpc.reset_mock()
        with patch.multiple(bot, dc_accid=1, dc_bot_instance=client, STATUS_REALTIME_CHATS=set()), \
             patch.object(bot, "queue_status_app"), patch("bot.time.time", return_value=NOW + 30 * step), Meter() as m:
            asyncio.run(bot.push_status_apps())
        conns.append(m.connections)
        calls.append(sum(len(c.call_args_list) for c in (rpc.get_existing_msg_ids, rpc.get_basic_chat_info,
                                                         rpc.get_chat_contacts)))
    first_conns, first_calls = conns[0], calls[0]  # right after a start: every chat is evaluated once
    conns, calls = conns[1:], calls[1:]
    ordered = sorted(conns)
    label = f"status apps, {chats} chats, last sent {sent_ago // 60} min ago, {minutes} min of passes"
    row(f"{label}: first pass after start, connections / RPC calls", f"{first_conns} / {first_calls}")
    row(f"{label}: later passes, connections median / average / peak", f"{ordered[len(ordered) // 2]} / {sum(conns) / len(conns):.1f} / {max(conns)}")
    row(f"{label}: later passes, RPC calls average / peak", f"{sum(calls) / len(calls):.1f} / {max(calls)}")


def batch_parse(count=100, dns_ms=5):
    lookups = []

    def slow_lookup(host, *args, **kwargs):
        lookups.append(host)
        time.sleep(dns_ms / 1000)
        return [(2, 1, 6, "", ("93.184.216.34", 0))]
    targets = [{"url": f"https://batch{i}.example.org/", "type": "http"} for i in range(count)]
    bot._dns_cache.clear()
    with patch("socket.getaddrinfo", slow_lookup):
        started = time.monotonic()
        bot._parse_batch_targets(targets)
        wall = time.monotonic() - started
    row(f"peer batch of {count} targets: DNS lookups on the database pool", len(lookups))
    row(f"peer batch of {count} targets: time on one database worker ({dns_ms} ms per lookup)", f"{wall * 1000:.0f}", " ms")


def metrics(count=200, dns_ms=5):
    database.add_or_update_peer("peer@example.org", "Peer", 700, fingerprint="AB" * 20)
    peer = database.get_peer("peer@example.org")
    lookups = []

    def slow_lookup(host, *args, **kwargs):
        lookups.append(host)
        time.sleep(dns_ms / 1000)
        return [(2, 1, 6, "", ("93.184.216.34", 0))]
    items = [{"url": f"https://metric{i}.example.org/", "type": "http", "status": "up", "latency_ms": 5,
              "last_checked": NOW, "name": f"m{i}"} for i in range(count)]
    bot._dns_cache.clear()
    with patch("socket.getaddrinfo", slow_lookup):
        started = time.monotonic()
        bot._apply_peer_metrics(peer, {"msg_id": "bench", "metrics": items}, "mail")
        wall = time.monotonic() - started
    row(f"telemetry message with {count} metrics: DNS lookups", len(lookups))
    row(f"telemetry message with {count} metrics: handling time ({dns_ms} ms per lookup)", f"{wall * 1000:.0f}", " ms")


def quorum(targets=150):
    database.add_or_update_peer("p1@example.org", "P1", 701, fingerprint="CD" * 20)
    database.set_config("peer_share_scope", "all")
    group = [{"id": i, "dc_chat_id": 1 + i % 3, "url": f"https://q{i}.example.org/"} for i in range(targets)]
    with Meter() as m:
        for resource in group:
            asyncio.run(bot._quorum_resource_ids([resource]))
    row(f"{targets} failing targets, one check each: database connections", m.connections)
    row(f"{targets} failing targets, one check each: CPU", f"{m.cpu * 1000:.0f}", " ms")


def status_page(monitors=300):
    for i in range(monitors):
        database.add_resource(1, f"https://page{i}.example.org/", f"p{i}", "http")
    resources = database.get_resources(1)
    with Meter() as m:
        bot.get_dashboard_html("Chat", resources, 100.0)
    row(f"status page with {monitors} monitors: database connections", m.connections)
    row(f"status page with {monitors} monitors: CPU", f"{m.cpu * 1000:.0f}", " ms")


def ping_baselines(addresses=1000):
    for name in ("_ping_baseline_cache", "_ping_bad_streaks"):
        getattr(bot, name).clear()
    writes = []
    real_one = database.set_ping_baseline
    real_many = getattr(database, "set_ping_baselines", None)
    with patch.object(database, "set_ping_baseline", lambda *a: (writes.append(1), real_one(*a))[1]):
        with patch.object(database, "set_ping_baselines", lambda b: (writes.append(1), real_many(b))[1], create=True):
            with Meter() as m:
                for i in range(addresses):
                    bot.note_ping_sample(f"203.0.{i // 250}.{i % 250}", 20 + i % 7, False)
                if hasattr(bot, "flush_ping_baselines"):
                    bot.flush_ping_baselines()
    row(f"first ping sample of {addresses} addresses: write transactions", len(writes))
    row(f"first ping sample of {addresses} addresses: CPU", f"{m.cpu * 1000:.0f}", " ms")
    row("entries kept in the baseline cache afterwards", len(bot._ping_baseline_cache))


def user_chat_trim(chats=500):
    rpc = MagicMock()
    rpc.get_chatlist_entries.return_value = list(range(10, 10 + chats))
    rpc.get_message_ids.return_value = list(range(100, 140))
    rpc.get_message.return_value = {"timestamp": int(time.time())}
    client = MagicMock(rpc=rpc)
    bot.trim_user_chats(client, 1)
    calls = sum(len(c.call_args_list) for c in (rpc.get_message_ids, rpc.get_message))
    interval = getattr(bot, "USER_CHAT_TRIM_INTERVAL", bot.PEER_CHAT_TRIM_INTERVAL)
    row(f"user chat trim, {chats} chats: core RPC calls per pass", calls)
    row("user chat trim: passes per hour", 3600 // interval)
    row(f"user chat trim, {chats} chats: core RPC calls per hour", calls * (3600 // interval))


def admin_contact_miss(contacts=100, ticks=120):
    database.set_admin_email("owner@example.org")
    database.set_admin_fingerprint("AB" * 20)
    rpc = MagicMock()
    rpc.get_contact_ids.return_value = list(range(10, 10 + contacts))
    rpc.get_contact.return_value = {"address": "someone@example.org", "is_key_contact": True}
    rpc.lookup_contact_id_by_addr.return_value = None
    client = MagicMock(rpc=rpc)
    start = time.time()
    with patch.object(bot.dc_fingerprint, "get_contact_fingerprint", return_value="CD" * 20), \
         patch.object(bot.dc_fingerprint, "get_self_fingerprint", return_value="EF" * 20):
        for tick in range(ticks):  # one telemetry tick every 30 s for an hour
            with patch("bot.time.time", return_value=start + tick * 30):
                bot._admin_contact_id(client, 1)
    row(f"admin key contact unknown, {contacts} contacts: core RPC calls per hour", len(rpc.get_contact.call_args_list)
        + len(rpc.get_contact_ids.call_args_list))


def main():
    print(f"Version {bot.VERSION}\n\n| Measurement | Value |\n|---|---|")
    for step in (status_apps, status_apps_old, status_apps_hour, batch_parse, metrics, quorum, status_page, ping_baselines,
                 user_chat_trim, admin_contact_miss):
        with tempfile.TemporaryDirectory() as tmp:  # a fresh database for each measurement
            database.close_db()
            database.DB_PATH = str(Path(tmp) / "bench.db")
            database.init_db()
            step()
            database.close_db()


if __name__ == "__main__":
    os.environ.setdefault("ADMIN_DC_EMAIL", "")
    main()
