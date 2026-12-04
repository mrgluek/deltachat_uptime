"""3.3.1: only one node answers /gping in a chat that holds several nodes. Every node runs the same code on its own
view (own key, peer table, member list); a fake chat of 2 and of 8 nodes proves exactly one answers, /gping@name
makes the named node answer and the others stay silent, and the degraded cases keep the safer side (two answers
are better than none)."""
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import bot
import database

CHAT = 7
SENDER = 50          # the admin's contact id


def fp(n):
    return f"{n:040X}"


class Node:
    """One bot: its key, its view of the others (peer rows) and the members of the shared chat."""
    def __init__(self, i, version="3.3.1"):
        self.i, self.version = i, version
        self.email = f"node{i}@example.org"
        self.fp = fp(0xA0 + i)

    def peer_row(self, **extra):
        return {"email": self.email, "node_name": f"N{self.i}", "fingerprint": self.fp,
                "version": self.version, "is_offline": 0, **extra}


_REAL_CHOICE = bot._gping_answers_here


def run_node(me, nodes, *, members=None, rows=None, paused=(), text="/gping 1.1.1.1", counts=None):
    """Whether `me` answers a /gping in the shared chat, from its own view of `nodes`."""
    others = [n for n in nodes if n is not me]
    members = others if members is None else members
    ids = {100 + n.i: n for n in members}
    contacts = {SENDER: {"address": "admin@example.org"}, **{cid: {"address": n.email} for cid, n in ids.items()}}
    rpc = MagicMock()
    rpc.get_chat_contacts.return_value = [1, SENDER, *ids]
    rpc.get_contacts_by_ids.side_effect = lambda accid, wanted: {c: contacts[c] for c in wanted}
    client = MagicMock(rpc=rpc)
    peer_rows = rows if rows is not None else [n.peer_row() for n in others]
    msg = MagicMock(chat_id=CHAT, from_id=SENDER, text=text)
    with patch.object(bot.database, "get_all_peers", return_value=peer_rows) as peers, \
            patch.object(bot.dc_fingerprint, "get_self_fingerprint", return_value=me.fp) as own, \
            patch.object(bot, "_paused_vote_peers", return_value={bot._vote_peer_key(p): 1 for p in peer_rows
                                                                  if p["fingerprint"] in paused}):
        answered = _REAL_CHOICE(client, 1, msg)
    if counts is not None:
        counts.update(core=rpc.get_chat_contacts.call_count + rpc.get_contacts_by_ids.call_count,
                      reads=peers.call_count, own=own.call_count)
    return answered


class TestOneAnswer(unittest.TestCase):
    def test_two_nodes_exactly_one_answers(self):
        nodes = [Node(0), Node(1)]
        got = [run_node(n, nodes) for n in nodes]
        self.assertEqual(got, [True, False])  # the lowest key answers

    def test_eight_nodes_exactly_one_answers_whatever_the_key_order(self):
        for shuffle in range(8):
            nodes = [Node(i) for i in range(8)]
            for n in nodes:
                n.fp = fp((0xB0 + n.i * 5 + shuffle * 3) % 251 + 1)
            answers = [n for n in nodes if run_node(n, nodes)]
            self.assertEqual(len(answers), 1)
            self.assertIs(answers[0], min(nodes, key=lambda n: n.fp))

    def test_peers_not_in_the_chat_do_not_count(self):
        nodes = [Node(0), Node(1), Node(2)]
        # node 0 has the lowest key but is not a member: nodes 1 and 2 choose between themselves
        got = {n.i: run_node(n, nodes, members=[m for m in nodes if m is not n and m.i != 0]) for n in nodes[1:]}
        self.assertEqual(got, {1: True, 2: False})

    def test_a_chat_without_other_nodes_is_unchanged(self):
        nodes = [Node(0), Node(1)]
        self.assertTrue(run_node(nodes[1], nodes, members=[]))
        self.assertTrue(run_node(nodes[1], nodes, members=[], rows=[nodes[0].peer_row()]))

    def test_one_to_one_chat_answers_without_reading_anything_else(self):
        node, counts = Node(5), {}
        rpc = MagicMock()
        rpc.get_chat_contacts.return_value = [1, SENDER]
        with patch.object(bot.database, "get_all_peers") as peers:
            self.assertTrue(_REAL_CHOICE(MagicMock(rpc=rpc), 1, MagicMock(chat_id=CHAT, text="/gping x")))
        peers.assert_not_called()
        rpc.get_contacts_by_ids.assert_not_called()

    def test_the_choice_does_not_depend_on_address_case(self):
        nodes = [Node(0), Node(1)]
        rows = [dict(nodes[0].peer_row(), email=nodes[0].email.upper())]
        self.assertFalse(run_node(nodes[1], nodes, rows=rows))


class TestDegraded(unittest.TestCase):
    def test_old_peer_with_the_lowest_key_answers_alone(self):
        old, new = Node(0, "3.2.1"), Node(1)
        self.assertFalse(run_node(new, [old, new]))

    def test_old_peer_with_a_higher_key_answers_too(self):
        new, old = Node(0), Node(1, "3.3.0")
        self.assertTrue(run_node(new, [new, old]))  # two answers (the old node always answers), never none

    def test_peers_without_gping_or_version_are_not_candidates(self):
        for version in ("3.1.2", "2.30.0", None, ""):
            low, me = Node(0, version), Node(1)
            self.assertTrue(run_node(me, [low, me]), version)

    def test_offline_peer_is_skipped_and_the_next_one_answers(self):
        nodes = [Node(0), Node(1), Node(2)]
        rows = lambda me: [n.peer_row(is_offline=int(n.i == 0)) for n in nodes if n is not me]
        self.assertTrue(run_node(nodes[1], nodes, rows=rows(nodes[1])))
        self.assertFalse(run_node(nodes[2], nodes, rows=rows(nodes[2])))

    def test_vote_paused_peer_is_skipped(self):
        nodes = [Node(0), Node(1), Node(2)]
        self.assertTrue(run_node(nodes[1], nodes, paused={nodes[0].fp}))
        self.assertFalse(run_node(nodes[2], nodes, paused={nodes[0].fp}))

    def test_unknown_keys_or_failures_mean_answer(self):
        nodes = [Node(0), Node(1)]
        self.assertTrue(run_node(nodes[1], nodes, rows=[dict(nodes[0].peer_row(), fingerprint=None)]))
        rpc = MagicMock()
        rpc.get_chat_contacts.side_effect = RuntimeError("core busy")
        self.assertTrue(_REAL_CHOICE(MagicMock(rpc=rpc), 1, MagicMock(chat_id=CHAT)))
        with patch.object(bot.dc_fingerprint, "get_self_fingerprint", return_value=None):
            rpc = MagicMock()
            rpc.get_chat_contacts.return_value = [1, SENDER, 101]
            with patch.object(bot.database, "get_all_peers", return_value=[nodes[0].peer_row()]):
                self.assertTrue(_REAL_CHOICE(MagicMock(rpc=rpc), 1, MagicMock(chat_id=CHAT)))


class TestCost(unittest.TestCase):
    def test_eight_peers_cost_two_core_calls_one_read_and_one_key_lookup(self):
        nodes = [Node(i) for i in range(9)]
        counts = {}
        run_node(nodes[8], nodes, counts=counts)
        self.assertEqual(counts, {"core": 2, "reads": 1, "own": 1})


class TestHandler(unittest.TestCase):
    def call(self, me, nodes, text):
        rpc_node = MagicMock()
        event = MagicMock(msg=MagicMock(chat_id=CHAT, from_id=SENDER, text=text, id=9), payload="1.1.1.1")
        with patch.object(bot, "_is_dc_admin", return_value=True), \
                patch.object(bot, "_gping_answers_here", side_effect=lambda b, a, m: run_node(me, nodes, text=text)) as choose, \
                patch.object(bot, "_react") as react, \
                patch.object(bot, "_dc_send_msg_with_stats") as send, \
                patch.object(bot.globalping, "run_gping", return_value="ok") as run, \
                patch.object(bot, "async_event_loop", None):
            bot.gping_command(rpc_node, 1, event)
        return choose.call_count, react.call_count, send.call_count, run.call_count

    def test_silent_node_sends_nothing_and_spends_nothing(self):
        nodes = [Node(0), Node(1)]
        self.assertEqual(self.call(nodes[1], nodes, "/gping 1.1.1.1"), (1, 0, 0, 0))

    def test_chosen_node_answers(self):
        nodes = [Node(0), Node(1)]
        choose, react, send, run = self.call(nodes[0], nodes, "/gping 1.1.1.1")
        self.assertEqual((choose, run), (1, 1))

    def test_addressed_command_skips_the_choice(self):
        # the dispatcher already dropped the command on every node but the named one
        nodes = [Node(0), Node(1)]
        choose, react, send, run = self.call(nodes[1], nodes, "/gping@node1 1.1.1.1")
        self.assertEqual((choose, run), (0, 1))

    def test_no_arguments_from_a_silent_node_prints_no_usage(self):
        nodes = [Node(0), Node(1)]
        rpc_node = MagicMock()
        event = MagicMock(msg=MagicMock(chat_id=CHAT, from_id=SENDER, text="/gping"), payload="")
        with patch.object(bot, "_is_dc_admin", return_value=True), \
                patch.object(bot, "_gping_answers_here", return_value=False), \
                patch.object(bot, "_dc_send_msg_with_stats") as send:
            bot.gping_command(rpc_node, 1, event)
        send.assert_not_called()

    def test_non_admin_is_answered_as_before(self):
        event = MagicMock(msg=MagicMock(chat_id=CHAT, from_id=SENDER, text="/gping x"), payload="x")
        with patch.object(bot, "_is_dc_admin", return_value=False), \
                patch.object(bot, "_gping_answers_here") as choose, \
                patch.object(bot, "_dc_send_msg_with_stats") as send:
            bot.gping_command(MagicMock(), 1, event)
        choose.assert_not_called()
        self.assertIn("admin only", send.call_args.args[3].text if len(send.call_args.args) > 3 else send.call_args.args[2].text)


class FakeMsg(dict):
    @property
    def text(self):
        return self["text"]

    def __init__(self, text):
        super().__init__(text=text)


class TestAddressedByTheParser(unittest.TestCase):
    """The existing @suffix filter, through the real parser wrapper: only the named node sees the command."""
    def test_only_the_named_node_gets_the_command(self):
        seen = []
        for me, own in (("node0", "node0@example.org"), ("node1", "node1@example.org")):
            client = MagicMock()
            client._parse_command = lambda accid, event: seen.append((me, event.msg.text)) or None
            bot.setup_custom_command_parser(client)
            event = MagicMock(msg=FakeMsg("/gping@node1 1.1.1.1"))
            with patch.object(bot.dc_fingerprint, "get_self_addr", return_value=own), \
                    patch.object(bot.database, "get_local_node_name", return_value=me):
                client._parse_command(1, event)
        self.assertEqual(seen, [("node1", "/gping 1.1.1.1")])


if __name__ == "__main__":
    unittest.main()
