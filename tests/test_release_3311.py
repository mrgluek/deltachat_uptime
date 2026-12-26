"""3.3.11: compact node votes in the status app (app format version 7), so big chats keep their nodes."""
import json
import random
import shutil
import subprocess
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from test_release_305 import Base, STEP

import bot
import database

ROOT = Path(__file__).resolve().parents[1]
NODE_NAMES = ["🇩🇪 Frankfurt", "🇫🇮 Helsinki", "🇳🇱 Amsterdam", "🇷🇺 Moscow", "🇷🇺 Saint Petersburg",
              "🇬🇧 London", "🇺🇸 New York", "🇰🇿 Almaty", "🏠 Home server", "🇸🇬 Singapore"]
ERROR = "Connection timeout after 10 seconds"


def vote(node, status="up", latency=25, error=None):
    return {"node": node, "status": status, "latency_ms": latency, "error": error}


def expand(payload):
    """Python port of expandNodes in webxdc/index.html."""
    if not isinstance(payload.get("node_names"), list):
        return payload
    names = payload["node_names"]
    statuses = {char: status for status, char in bot._STATUS_VOTE_CHARS.items()}

    def monitor(row):
        if "ns" not in row:
            return row
        full = {key: value for key, value in row.items() if key not in ("ns", "nl", "ne")}
        latency, errors = row.get("nl", []), row.get("ne", {})
        full["nodes"] = [vote(names[i], statuses[char], latency[i] if i < len(latency) else None, errors.get(str(i)))
                         for i, char in enumerate(row["ns"]) if char != "."]
        return full

    out = {key: value for key, value in payload.items() if key != "node_names"}
    for key in ("monitors", "chg"):
        if key in out:
            out[key] = [monitor(row) for row in out[key]]
    return out


def votes_of(monitor):
    return sorted(((v["node"], v["status"], v["latency_ms"], v["error"]) for v in monitor.get("nodes", [])), key=str)


def make_state(monitors=200, nodes=10):
    """A chat like the production one: realistic names, a few monitors failing on some nodes, journal data."""
    rows = []
    for i in range(monitors):
        failing = i % 15 == 0
        host = f"mail{i}.example-chat.org"
        rows.append({"id": i + 1, "name": host, "type": "http", "url": f"https://{host}/health",
                     "status": "down" if failing else "up", "since": 1_790_000_000 + i, "uptime30": 99.95123456789,
                     "nodes": [vote(name, "down", None, ERROR) if failing and n < 3 else
                               vote(name, "up", 20 + (i * 7 + n * 13) % 400)
                               for n, name in enumerate(NODE_NAMES[:nodes])]})
    events = [{"ts": 1_790_000_000, "kind": "incident_start", "text": f"🔴 mail{i}.example-chat.org is down"} for i in range(20)]
    incidents = [{"id": i, "status": "resolved", "started_at": 1_790_000_000, "resolved_at": 1_790_000_100,
                  "names": [f"mail{i}.example-chat.org"], "count": 1} for i in range(20)]
    partials = [{"monitor": f"mail{i}", "started_at": 1_790_000_000, "ended_at": None} for i in range(10)]
    return {"v": bot.WEBXDC_APP_VERSION, "chat": "Chat", "generated_at": 1_790_000_500,
            "counts": {"up": monitors, "partial": 0, "down": 0}, "monitors": rows, "events": events,
            "event_serial": 20, "incidents": incidents, "partial_outages": partials}


def encode(state, limit=60000, compact=True):
    text = bot._status_update_json(json.loads(json.dumps(state)), limit, compact=compact)
    return json.loads(text)["payload"], len(text.encode())


class TestSizes(unittest.TestCase):
    def test_200_monitors_x_10_nodes_keep_every_vote_under_the_limit(self):
        state = make_state()
        long_form, _ = encode(state, compact=False)
        self.assertTrue(long_form["node_flags_omitted"])  # what 3.3.10 sends
        for limit in (60000, bot.REALTIME_MAX_BYTES - 32):
            payload, size = encode(state, limit)
            self.assertLessEqual(size, limit)
            self.assertNotIn("node_flags_omitted", payload)
            self.assertEqual(payload["v"], 7)
            full = expand(payload)
            for got, want in zip(full["monitors"], state["monitors"]):
                self.assertEqual([(v["node"], v["status"]) for v in got["nodes"]],
                                 [(v["node"], v["status"]) for v in want["nodes"]])

    def test_91_monitors_x_9_nodes_lose_nothing(self):
        state = make_state(91, 9)
        payload, size = encode(state)
        self.assertLess(size, 40000)
        self.assertFalse([k for k in payload if k.endswith("_omitted")])
        self.assertEqual([votes_of(m) for m in expand(payload)["monitors"]], [votes_of(m) for m in state["monitors"]])

    def test_latency_and_errors_go_before_names_and_urls_and_those_before_votes(self):
        state = make_state(100, 9)
        for monitor in state["monitors"]:
            monitor["url"] += "/" + "p" * 100
        full = dict(state, events=[], incidents=[], partial_outages=[])

        def size_with(**trim):
            changed = json.loads(json.dumps(full))
            for monitor in changed["monitors"]:
                if trim.get("details"):
                    for v in monitor["nodes"]:
                        v["latency_ms"] = v["error"] = None
                if trim.get("urls"):
                    monitor["url"] = ""
            return encode(changed, 10 ** 6)[1] + 400  # room for the *_omitted flags

        payload, _ = encode(state, size_with(details=True))
        self.assertTrue(payload["details_omitted"])
        self.assertNotIn("node_flags_omitted", payload)
        self.assertTrue(payload["monitors"][1]["url"])
        self.assertNotIn("nl", payload["monitors"][1])
        payload, _ = encode(state, size_with(details=True, urls=True))
        self.assertEqual(payload["monitors"][1]["url"], "")
        self.assertNotIn("node_flags_omitted", payload)
        self.assertEqual(len(payload["monitors"][1]["ns"]), 9)
        payload, size = encode(state, size_with(details=True, urls=True) - 1600)
        self.assertTrue(payload["node_flags_omitted"])
        self.assertNotIn("ns", json.dumps(payload["monitors"]))
        self.assertNotIn("nodes", expand(payload)["monitors"][1])  # the app shows none

    def test_compaction_leaves_the_state_alone_and_keeps_what_does_not_fit(self):
        monitors = [{"id": 1, "nodes": [vote("b", "unstable", None, "node network unstable"), vote("a", "unknown", None)]},
                    {"id": 2, "nodes": [vote("a", "degraded", 7, "slow")]},
                    {"id": 3, "nodes": []},
                    {"id": 4, "nodes": [vote("a", "weird")]},
                    {"id": 5, "nodes": [vote("a"), vote("a", "down")]},
                    {"id": 6, "nodes": [vote(None)]}]
        before = json.loads(json.dumps(monitors))
        names, wire = bot._status_compact_monitors(monitors)
        self.assertEqual(monitors, before)
        self.assertEqual(names, ["b", "a"])
        self.assertEqual(wire[0], {"id": 1, "ns": "x?", "ne": {"0": "node network unstable"}})
        self.assertEqual(wire[1], {"id": 2, "ns": ".g", "nl": [None, 7], "ne": {"1": "slow"}})
        self.assertEqual(wire[2], {"id": 3})
        self.assertEqual(wire[3:], before[3:])  # unknown status, a name twice, no name: the long form


class Deliveries(Base):
    version = "7"
    nodes = 9

    def votes(self, rid, tag="", names=None):
        return json.dumps([vote(name, latency=20 + (rid + n) % 50) for n, name in enumerate(names or NODE_NAMES[:self.nodes])])


class TestVersions(Deliveries):
    def test_instances_at_5_and_6_keep_the_long_form_until_rotation(self):
        self.make_monitors(10)
        for version in ("5", "6"):
            with self.subTest(version):
                self.existing(version=version)
                database.set_config("webxdc_update_count:1", "0")
                for i in range(2):
                    self.now += STEP
                    self.flip(self.rids[i])
                    payload = self.deliver()[0]["payload"]
                    self.assertNotIn("node_names", payload)
                    for monitor in payload.get("chg", payload.get("monitors")):
                        self.assertNotIn("ns", monitor)
                        self.assertEqual(len(monitor["nodes"]), 9)
                self.assertEqual(payload.get("delta"), 1 if version == "6" else None)
        self.rpc.send_msg.assert_not_called()  # no re-post at deploy

    def test_a_new_instance_is_version_7_and_gets_compact_snapshots_and_deltas(self):
        self.make_monitors(10)
        bot._deliver_status_app(1, self.client, 1)
        self.assertEqual(database.get_config("webxdc_app_version:1"), "7")
        for version, ok in (("4", False), ("5", True), ("6", True), ("7", True), ("8", False), (None, False)):
            self.assertIs(bot._status_app_version_ok(version), ok, version)
        database.set_config("webxdc_pin_pending:1", "")
        self.existing()
        snapshot = self.deliver()[0]["payload"]
        self.assertEqual((snapshot["v"], snapshot["snap"]), (7, 1))
        self.assertEqual(snapshot["node_names"], NODE_NAMES[:9])
        self.now += STEP
        self.flip(self.rids[3])
        delta = self.deliver()[0]["payload"]
        self.assertEqual((delta["v"], delta["delta"], delta["base"]), (7, 1, snapshot["generated_at"]))
        self.assertEqual(delta["node_names"], NODE_NAMES[:9])
        self.assertEqual([m["ns"] for m in delta["chg"]], ["u" * 9])

    def test_200_monitors_x_10_nodes_delivered_with_votes_and_a_bounded_delta(self):
        self.nodes = 10
        self.make_monitors(200)
        self.existing()
        snapshot, size = self.deliver()
        self.assertLessEqual(size, 60000)
        self.assertNotIn("node_flags_omitted", snapshot["payload"])
        self.assertEqual({m["ns"] for m in snapshot["payload"]["monitors"]}, {"u" * 10})
        self.now += STEP
        self.flip(self.rids[100])
        delta, delta_size = self.deliver()
        self.assertEqual(delta["payload"]["delta"], 1)
        self.assertEqual(len(delta["payload"]["chg"]), 1)
        self.assertLess(delta_size, 3000)
        self.assertLess(delta_size, bot.STATUS_DELTA_MAX_RATIO * size)

    def test_compact_form_costs_no_database_work(self):
        counts = {}
        self.make_monitors(150)
        for version, rids in (("6", self.rids[:2]), ("7", self.rids[2:4])):
            self.existing(version=version)
            database.set_config("webxdc_update_count:1", "1")
            self.now += 4000  # out of the hourly window, so both versions start from the same attempt lists
            self.flip(rids[0])
            self.deliver()
            self.now += STEP
            self.flip(rids[1])
            conns, reads = [], []
            real_connect, real_get = database._connect, database.get_config
            with patch.object(database, "_connect", side_effect=lambda *a, **kw: (conns.append(1), real_connect(*a, **kw))[1]), \
                    patch.object(database, "get_config", side_effect=lambda *a, **kw: (reads.append(1), real_get(*a, **kw))[1]):
                self.assertEqual(self.deliver()[0]["payload"].get("delta"), 1)
            counts[version] = (len(conns), len(reads))
        self.assertEqual(counts["6"], counts["7"])
        state = bot.build_status_state(1)
        with patch.object(database, "_connect", side_effect=AssertionError("database used")):
            bot._status_update_json(state, 60000, compact=True)


class TestRealtime(Deliveries):
    def test_the_channel_uses_the_form_of_its_instance_and_reads_the_version_once(self):
        self.make_monitors(5)
        for msg_id, version in ((321, "6"), (322, "7")):
            database.set_chat_webxdc(1, msg_id)
            database.set_config("webxdc_app_version:1", version)
            with patch.dict(bot._realtime_channels, clear=True):
                real_get = database.get_config
                with patch.object(database, "get_config", side_effect=real_get) as get:
                    for _ in range(3):
                        bot._realtime_join(self.client, 1, msg_id, 1)
                    for _ in range(3):
                        self.assertTrue(bot._send_realtime_state(self.client, 1, msg_id, force=True))
                self.assertEqual([c.args[0] for c in get.call_args_list].count("webxdc_app_version:1"), 1)
            frame = json.loads(bytes(self.rpc.send_webxdc_realtime_data.call_args[0][2]))
            payload = frame["u"]["payload"]
            self.assertEqual("node_names" in payload, version == "7")
            self.assertEqual(len(expand(payload)["monitors"][0]["nodes"]), 9)


@unittest.skipUnless(shutil.which("node"), "Node.js is needed to exercise the app JavaScript")
class TestApp(unittest.TestCase):
    def run_app(self, payloads):
        """Feeds the payloads to the app; returns the node lines of each rendered monitor, keyed by its title."""
        script = (ROOT / "webxdc/index.html").read_text().split("<script>")[1].split("</script>")[0]
        harness = '''const nodes = new Map();
function node() { return {textContent:'', value:'', hidden:false, children:[],
  append(...items) { this.children.push(...items); }, replaceChildren() { this.children=[]; }, addEventListener() {}}; }
global.document = {getElementById(id) { if (!nodes.has(id)) nodes.set(id,node()); return nodes.get(id); }, createElement:node};
global.window = {};
'''
        checks = '''
for (const p of JSON.parse(require('fs').readFileSync(0, 'utf8'))) acceptPayload(p);
const lines = {};
for (const row of document.getElementById('monitors').children) {
  lines[row.children[0].textContent] = row.children.at(-1).children.map(li => li.textContent);
}
console.log(JSON.stringify(lines));
'''
        result = subprocess.run(["node", "-e", harness + script + checks], input=json.dumps(payloads),
                                capture_output=True, text=True, check=True)
        return json.loads(result.stdout)

    def test_the_same_lines_as_with_the_long_form(self):
        state = make_state(40, 9)
        long_form, _ = encode(state, compact=False)
        want = self.run_app([long_form])
        self.assertEqual(self.run_app([encode(state)[0]]), want)  # nodes voting in one order: the order stays too
        self.assertEqual(len(want), 40)
        self.assertIn("🇩🇪 Frankfurt 🔴 down · " + ERROR, want["🔴 mail0.example-chat.org"])

    def test_every_status_gives_the_same_line(self):
        state = make_state(40, 9)
        state["monitors"][1]["nodes"] = [vote(NODE_NAMES[0], "unstable", None, "node network unstable"),
                                         vote(NODE_NAMES[2], "unknown", None), vote("", "degraded", 0, "slow"),
                                         vote(NODE_NAMES[4], "up", None)]
        state["monitors"][2]["nodes"] = []
        state["monitors"][3]["nodes"] = [vote("Only", "weird")]
        long_form, _ = encode(state, compact=False)
        compact, _ = encode(state)
        want, got = self.run_app([long_form]), self.run_app([compact])
        self.assertEqual({k: sorted(v) for k, v in got.items()}, {k: sorted(v) for k, v in want.items()})

    def test_votes_in_another_order_give_the_same_set_of_lines(self):
        state = make_state(12, 9)
        for i, monitor in enumerate(state["monitors"]):
            monitor["nodes"] = monitor["nodes"][i % 9:] + monitor["nodes"][:i % 9]
        want = self.run_app([encode(state, compact=False)[0]])
        got = self.run_app([encode(state)[0]])
        self.assertEqual({k: sorted(v) for k, v in got.items()}, {k: sorted(v) for k, v in want.items()})

    def test_a_delta_with_another_node_list_than_its_base(self):
        base = make_state(6, 4)
        later = json.loads(json.dumps(base))
        later["generated_at"] += 60
        # one node gone from a monitor, a new one first in the list: the delta's name list shares no index
        later["monitors"][1]["nodes"] = [vote("New node", "down", None, ERROR)] + later["monitors"][1]["nodes"][2:]
        later["monitors"][4]["nodes"] = [vote("New node", "up", 5)]
        record = bot._status_sent_record(later)
        prev = bot._status_sent_record(base)
        delta = json.loads(bot._status_delta_json(later, prev, record, 60000, None, 80000, compact=True))["payload"]
        self.assertEqual([m["id"] for m in delta["chg"]], [2, 5])
        self.assertEqual(delta["node_names"][0], "New node")
        got = self.run_app([encode(base)[0], delta])
        want = self.run_app([encode(later, compact=False)[0]])
        self.assertEqual(got, want)
        self.assertEqual(got["🟢 mail4.example-chat.org"], ["New node 🟢 up · 5 ms"])


SECTIONS = ("events", "event_serial", "incidents", "partial_outages")


def view(state):
    """What an app that applied an update must show: everything but the measurements that travel with snapshots."""
    return ([(m["id"], m["name"], m["url"], m["type"], m["status"], m["since"],
              sorted([n["node"], n["status"]] for n in m.get("nodes", []))) for m in state["monitors"]],
            {key: state.get(key) for key in SECTIONS})


def app_states(payloads):
    """Feeds [payload, live] pairs to the app; returns the state it shows after each."""
    script = (ROOT / "webxdc/index.html").read_text().split("<script>")[1].split("</script>")[0]
    harness = '''const nodes = new Map();
function node() { return {textContent:'', value:'', hidden:false, children:[],
  append(...items) { this.children.push(...items); }, replaceChildren() { this.children=[]; }, addEventListener() {}}; }
global.document = {getElementById(id) { if (!nodes.has(id)) nodes.set(id,node()); return nodes.get(id); }, createElement:node};
global.window = {};
'''
    checks = '''
const shown = [];
for (const [p, live] of JSON.parse(require('fs').readFileSync(0, 'utf8'))) {
  acceptPayload(p, live);
  shown.push(currentState || null);
}
console.log(JSON.stringify(shown));
'''
    result = subprocess.run(["node", "-e", harness + script + checks], input=json.dumps(payloads),
                            capture_output=True, text=True, check=True)
    return json.loads(result.stdout)


class Sections(Deliveries):
    """A chat whose journal, incidents and partial outages change now and then between updates."""

    def setUp(self):
        super().setUp()
        self.make_monitors(12)
        self.existing()

    def incident(self):
        incident = database.create_incident(1, self.now)
        with database._writer_transaction() as conn:
            conn.execute("INSERT INTO downtime_events (resource_id, went_down_at, incident_id) VALUES (?, ?, ?)",
                         (self.rids[incident % 12], self.now, incident))

    def set_vote(self, rid, n, status):
        votes = json.loads(database.get_resource_by_id(rid)["last_votes"])
        votes[n] = vote(votes[n]["node"], status, 30 if status == "up" else None, None if status == "up" else ERROR)
        self.set_fields(rid, last_votes=json.dumps(votes))

    def step(self):
        """Delivers one update; returns (payload, the bot's full state at that moment)."""
        update, _ = self.deliver()
        return update["payload"], bot.build_status_state(1)


class TestUnchangedSections(Sections):
    def test_a_delta_carries_only_the_sections_that_changed(self):
        database.add_chat_event(1, "incident_start", "first", once=1)
        self.incident()
        database.start_partial_outage(self.rids[0], self.now, "[]")
        first, _ = self.step()
        self.assertTrue(all(first[key] for key in SECTIONS))
        self.now += STEP
        self.set_vote(self.rids[2], 3, "down")
        delta, _ = self.step()
        self.assertEqual(delta["delta"], 1)
        self.assertEqual([m["id"] for m in delta["chg"]], [self.rids[2]])
        for key in SECTIONS:
            self.assertNotIn(key, delta)
        for change, present in ((lambda: database.add_chat_event(1, "incident_start", "second", once=2), {"events", "event_serial"}),
                                (self.incident, {"incidents"}),
                                (lambda: database.start_partial_outage(self.rids[1], self.now, "[]"), {"partial_outages"})):
            self.now += STEP
            change()
            delta, _ = self.step()
            self.assertEqual(delta["delta"], 1)
            self.assertEqual({key for key in SECTIONS if key in delta}, present)

    def test_a_record_without_section_hashes_sends_every_section(self):
        self.step()
        record = json.loads(database.get_config("webxdc_sent:1"))
        del record["s"]
        database.set_config("webxdc_sent:1", json.dumps(record))
        self.now += STEP
        self.flip(self.rids[0])
        delta, _ = self.step()
        self.assertEqual(delta["delta"], 1)
        self.assertEqual({key for key in SECTIONS if key in delta}, set(SECTIONS))

    def test_version_6_deltas_keep_every_section(self):
        self.existing(version="6")
        self.step()
        self.assertNotIn("s", json.loads(database.get_config("webxdc_sent:1")))
        self.now += STEP
        self.flip(self.rids[0])
        delta, _ = self.step()
        self.assertEqual(delta["delta"], 1)
        self.assertEqual({key for key in SECTIONS if key in delta}, set(SECTIONS))

    def test_a_failed_send_makes_the_next_update_a_snapshot(self):
        self.step()
        self.now += STEP
        self.incident()
        self.rpc.send_webxdc_status_update.side_effect = RuntimeError("unsure")
        bot._deliver_status_app(1, self.client, 1, known_msg_id=321)
        self.rpc.send_webxdc_status_update.side_effect = None
        self.now += STEP
        self.flip(self.rids[0])
        payload, _ = self.step()
        self.assertEqual(payload.get("snap"), 1)
        self.assertNotIn("delta", payload)


@unittest.skipUnless(shutil.which("node"), "Node.js is needed to exercise the app JavaScript")
class TestAppSequences(Sections):
    def sequence(self, updates=45, seed=11):
        """Real updates of a chat with random vote, monitor and journal changes; the truth at each of them."""
        rng = random.Random(seed)
        database.add_chat_event(1, "incident_start", "first", once=1)
        sent, truth = [], {}
        for i in range(updates):
            if i:
                self.now += STEP
                self.set_vote(rng.choice(self.rids), rng.randrange(9), rng.choice(("up", "down", "degraded")))
                self.flip(rng.choice(self.rids))
                if rng.random() < 0.3:
                    database.add_chat_event(1, "incident_start", f"event {i}", once=100 + i)
                if rng.random() < 0.2:
                    self.incident()
                if rng.random() < 0.2:
                    database.start_partial_outage(rng.choice(self.rids), self.now, "[]")
            payload, state = self.step()
            sent.append(payload)
            truth[payload["generated_at"]] = view(state)
        self.assertGreater(sum(bool(p.get("delta")) for p in sent), 30)
        self.assertTrue(any(p.get("delta") and "incidents" not in p for p in sent))
        return sent, truth

    def check(self, received, truth):
        """Whatever arrived, what the app shows is exactly the bot's state of that moment, never a mix."""
        shown = app_states([[payload, False] for payload in received])
        for state in shown:
            if state is not None:
                self.assertEqual(json.loads(json.dumps(view(state))), json.loads(json.dumps(truth[state["generated_at"]])),
                                 state["generated_at"])
        return shown

    def test_complete_missed_and_reordered_updates(self):
        sent, truth = self.sequence()
        shown = self.check(sent, truth)
        self.assertEqual([s["generated_at"] for s in shown], [p["generated_at"] for p in sent])
        for lost in (1, 3, 25):
            with self.subTest(lost=lost):
                shown = self.check(sent[:lost] + sent[lost + 1:], truth)
                self.assertEqual(shown[-1]["generated_at"], sent[-1]["generated_at"])  # healed by a snapshot
        for seed in range(3):
            with self.subTest(seed=seed):
                rng = random.Random(seed)
                received = [p for p in sent if rng.random() > 0.1]
                for i in range(len(received) - 1):
                    if rng.random() < 0.25:
                        received[i], received[i + 1] = received[i + 1], received[i]
                self.check(received, truth)

    def test_a_live_state_does_not_leave_a_stale_vote_behind(self):
        for version, other in (("6", self.rids[5]), ("7", self.rids[7])):
            with self.subTest(version):
                self.existing(version=version)
                database.set_config("webxdc_update_count:1", "0")
                self.now += 4000
                self.set_vote(self.rids[1], 0, "up")
                first, _ = self.step()
                self.now += STEP
                self.set_vote(self.rids[1], 0, "down")
                live = json.loads(bot._encode_realtime_state(bot.build_status_state(1), version == "7"))["u"]["payload"]
                self.now += STEP
                self.set_vote(self.rids[1], 0, "up")  # back before the next mail: its delta does not list the monitor
                self.set_vote(other, 0, "down")
                delta, state = self.step()
                self.assertEqual([m["id"] for m in delta["chg"]], [other])
                shown = app_states([[first, False], [live, True], [delta, False]])
                by_id = {m["id"]: m for m in shown[-1]["monitors"]}
                self.assertEqual(by_id[self.rids[1]]["nodes"][0]["status"], "up")
                self.assertEqual(json.loads(json.dumps(view(shown[-1]))), json.loads(json.dumps(view(state))))

    def test_a_newer_live_state_stays_over_an_older_mail_update(self):
        first, _ = self.step()
        self.now += STEP
        self.flip(self.rids[0])
        delta, _ = self.step()
        self.now += STEP
        live = json.loads(bot._encode_realtime_state(bot.build_status_state(1), True))["u"]["payload"]
        shown = app_states([[first, False], [live, True], [delta, False]])
        self.assertEqual([s["generated_at"] for s in shown], [first["generated_at"]] + [live["generated_at"]] * 2)


class TestJoinDuringRotation(Sections):
    def test_a_replaced_instance_never_gets_the_compact_form(self):
        database.set_chat_webxdc(1, 999)  # the replacement is recorded; the version config is already its own
        with patch.dict(bot._realtime_channels, clear=True):
            bot._realtime_join(self.client, 1, 321, 1)
            bot._realtime_join(self.client, 1, 999, 1)
            self.assertFalse(bot._realtime_channels[321]["compact"])
            self.assertTrue(bot._realtime_channels[999]["compact"])


class TestRelease(unittest.TestCase):
    def test_version_has_a_changelog_section(self):
        self.assertGreaterEqual(tuple(map(int, bot.VERSION.split("."))), (3, 3, 11))
        self.assertIn("## [3.3.11]", (ROOT / "CHANGELOG.md").read_text())


if __name__ == "__main__":
    unittest.main()
