"""Benchmark for the 3.3.11 compact node votes; run it from the repository root.

    python -m tools.loadbench.release3311 [--updates 100] [--versions 6,7]

The delta benchmark of release305 (real _deliver_status_app, stub RPC) on a fixture like a busy chat: realistic
node and monitor names, a few failing monitors with error texts, incidents with the names of the monitors they
affected, partial outages and journal events. Each update flips the status of 1-3 monitors; in the "busy" case it
also changes 5 node votes, and every 4th update adds an incident, a partial outage and a journal event. Compares
app version 6 (long node votes, unchanged from 3.3.10) with version 7 (compact, unchanged journal sections left
out of deltas) at 91 monitors x 9 nodes and 200 x 10: size of the first snapshot, median delta, total, CPU per
update (the whole delivery pass, including building the state), CPU of encoding one snapshot, and what the first
snapshot had to leave out.
"""
import argparse
import json
import random
import time

from tools.loadbench import release305

NODE_NAMES = ["🇩🇪 Frankfurt", "🇫🇮 Helsinki", "🇳🇱 Amsterdam", "🇷🇺 Moscow", "🇷🇺 Saint Petersburg",
              "🇬🇧 London", "🇺🇸 New York", "🇰🇿 Almaty", "🏠 Home server", "🇸🇬 Singapore"]
ERRORS = ["Connection timeout after 10 seconds", "Cannot connect to host [Connect call failed]"]


class Fixture:
    def __init__(self, nodes, busy=False):
        self.nodes = NODE_NAMES[:nodes]
        self.busy = busy
        self.rng = random.Random(3)

    def monitor(self, i):
        host = f"mail{i}.example-chat.org"
        failing = i % 15 == 0  # a few monitors are down, seen by three nodes
        votes = []
        for n, node in enumerate(self.nodes):
            down = failing and n < 3
            votes.append({"node": node, "status": "down" if down else "up", "latency_ms": None if down else 20 + (i * 7 + n * 13) % 400,
                          "error": ERRORS[n % 2] if down else None})
        return f"https://{host}/health", host, votes, "down" if failing else "up"

    def incident(self, database, rids, at):
        """A resolved incident of three monitors, so its names travel with it."""
        incident = database.create_incident(1, at)
        with database._writer_transaction() as conn:
            conn.executemany("INSERT INTO downtime_events (resource_id, went_down_at, went_up_at, incident_id) "
                             "VALUES (?, ?, ?, ?)",
                             [(rid, at, at + 60, incident) for rid in self.rng.sample(rids, 3)])
        database.resolve_incident(incident, at + 60)

    def journal(self, database, rids, now):
        for i in range(20):
            self.incident(database, rids, now - 25000 + i * 1000)
        for i, rid in enumerate(rids[:10]):
            database.start_partial_outage(rid, now - 3000 - i, "[]")
        for i in range(20):
            database.add_chat_event(1, "incident_start", f"🔴 mail{i}.example-chat.org is down (3 of {len(self.nodes)} nodes)",
                                    once=i)

    def tick(self, database, rids, i, now):
        if not self.busy:
            return
        for rid in self.rng.sample(rids, 5):
            votes = json.loads(database.get_resource_by_id(rid)["last_votes"])
            vote = self.rng.choice(votes)
            if vote["status"] == "down":
                vote.update(status="up", latency_ms=33, error=None)
            else:
                vote.update(status="down", latency_ms=None, error=ERRORS[0])
            with database._writer_transaction() as conn:
                conn.execute("UPDATE resources SET last_votes = ? WHERE id = ?", (json.dumps(votes), rid))
        if i % 4 == 0:
            self.incident(database, rids, now)
            database.start_partial_outage(self.rng.choice(rids), now, "[]")
            database.add_chat_event(1, "incident_start", f"🔴 mail{i}.example-chat.org is down (3 of {len(self.nodes)} nodes)",
                                    once=1000 + i)


def encode_cpu(version, fixture, monitors, rounds=50):
    """CPU ms of one _status_update_json call on a fresh state (the state is trimmed in place, so it is copied)."""
    import copy

    import bot
    state = {"v": bot.WEBXDC_APP_VERSION, "chat": "Bench", "generated_at": 1_000_000,
             "counts": {"up": monitors, "partial": 0, "down": 0}, "events": [], "event_serial": 0, "incidents": [],
             "partial_outages": [], "monitors": []}
    for i in range(monitors):
        url, name, votes, status = fixture.monitor(i)
        state["monitors"].append({"id": i + 1, "name": name, "type": "http", "url": url, "status": status,
                                  "since": 900_000 + i, "uptime30": 99.9, "nodes": votes})
    spent = 0.0
    for _ in range(rounds):
        fresh = copy.deepcopy(state)
        start = time.process_time()
        if version >= "7":
            bot._status_update_json(fresh, 60000, compact=True)
        else:
            bot._status_update_json(fresh, 60000)
        spent += time.process_time() - start
    return 1000 * spent / rounds


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--updates", type=int, default=100)
    ap.add_argument("--versions", default="6,7")
    args = ap.parse_args()
    for monitors, nodes in ((91, 9), (200, 10)):
        for busy in (False, True):
            print(f"{monitors} monitors x {nodes} nodes, {args.updates} updates, "
                  f"{'busy: votes and journal change' if busy else 'monitor status changes only'}")
            for version in args.versions.split(","):
                payloads = []
                fixture = Fixture(nodes, busy)
                sizes, cpu = release305.run("on", monitors, nodes, args.updates, version=version, fixture=fixture,
                                            payloads=payloads)
                deltas = sorted(size for size, p in zip(sizes, payloads) if p.get("delta"))
                omitted = sorted(k for k in payloads[0] if k.endswith("_omitted")) or ["nothing"]
                print(f"  app {version}: snapshot {sizes[0]} B (omitted: {', '.join(omitted)}), "
                      f"median delta {deltas[len(deltas) // 2] if deltas else '-'} B, {len(deltas)} deltas, "
                      f"total {sum(sizes)} B per {len(sizes)} updates, CPU {1000 * sum(cpu) / len(cpu):.1f} ms per update, "
                      f"encode {encode_cpu(version, fixture, monitors):.2f} ms")


if __name__ == "__main__":
    main()
