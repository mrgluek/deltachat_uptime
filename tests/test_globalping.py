"""/gping: parser, guard, hourly budget, one create and bounded polls, reply format. The Globalping API is
always mocked: nothing here (or in CI) talks to the network."""
import asyncio
import ipaddress
import os
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

os.environ.setdefault("DB_PATH", "test_globalping.db")
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import globalping as gp  # noqa: E402


def public_resolver(*addresses):
    async def resolve(host):
        return list(addresses) or ["93.184.216.34"]
    return resolve


class TestParser(unittest.TestCase):
    def test_the_owners_example(self):
        req = gp.parse_gping("from RU gluek.info:25")
        self.assertEqual((req.kind, req.host, req.port, req.locations, req.limit),
                         ("tcp", "gluek.info", 25, ["RU"], None))
        self.assertEqual(req.probe_count, 1)

    def test_default_locations_and_targets(self):
        req = gp.parse_gping("gluek.info")
        self.assertEqual((req.kind, req.location_list, req.probe_count), ("ping", ["RU", "DE", "NL", "US"], 4))
        self.assertEqual(gp.parse_gping("1.1.1.1").kind, "ping")
        self.assertEqual(gp.parse_gping("2606:4700:4700::1111").host, "2606:4700:4700::1111")
        v6 = gp.parse_gping("[2606:4700:4700::1111]:443")
        self.assertEqual((v6.kind, v6.host, v6.port), ("tcp", "2606:4700:4700::1111", 443))

    def test_locations_and_limit(self):
        req = gp.parse_gping("from RU,DE,AS12389 limit 6 example.com")
        self.assertEqual((req.locations, req.limit, req.probe_count), (["RU", "DE", "AS12389"], 6, 6))
        self.assertEqual(gp.parse_gping("limit 5 from RU, DE example.com").locations, ["RU", "DE"])
        self.assertEqual(gp.parse_gping("from RU ,DE example.com").locations, ["RU", "DE"])
        self.assertEqual(gp.parse_gping('from "New York",Moscow example.com').locations, ["New York", "Moscow"])
        self.assertEqual(gp.parse_gping("limit=3 from RU,DE,NL example.com").limit, 3)
        self.assertEqual(gp.parse_gping("FROM ru example.com").locations, ["ru"])

    def test_target_kinds(self):
        http = gp.parse_gping("https://example.com/a/b?x=1")
        self.assertEqual((http.kind, http.host, http.scheme, http.path, http.query, http.port),
                         ("http", "example.com", "https", "/a/b", "x=1", None))
        self.assertEqual(gp.parse_gping("http://example.com:8080").port, 8080)
        dns = gp.parse_gping("dns example.com")
        self.assertEqual((dns.kind, dns.host, dns.record), ("dns", "example.com", "A"))
        self.assertEqual(gp.parse_gping("dns:example.com").host, "example.com")
        self.assertEqual(gp.parse_gping("dns example.com mx").record, "MX")
        trace = gp.parse_gping("from DE trace example.com")
        self.assertEqual((trace.kind, trace.host, trace.locations), ("trace", "example.com", ["DE"]))
        self.assertEqual(gp.parse_gping("trace:example.com").kind, "trace")

    def test_trace_with_a_port_and_typographic_quotes(self):
        req = gp.parse_gping("trace example.com:25")
        self.assertEqual((req.kind, req.host, req.port), ("trace", "example.com", 25))
        self.assertEqual(gp.parse_gping("trace:example.com:25").port, 25)
        self.assertIsNone(gp.parse_gping("trace example.com").port)
        self.assertEqual(req.title(), "trace example.com:25")
        body = gp.build_body(req, "example.com")
        self.assertEqual((body["type"], body["measurementOptions"]), ("mtr", {"packets": 3, "protocol": "TCP", "port": 25}))
        self.assertNotIn("port", gp.build_body(gp.parse_gping("trace example.com"), "example.com")["measurementOptions"])
        with self.assertRaises(gp.GpingError):
            gp.parse_gping("trace example.com:99999")
        for text in ('from \u201cNew York\u201d,Moscow example.com', 'from \u00abNew York\u00bb,Moscow example.com',
                     'from "New York",Moscow example.com', 'from \u201eNew York\u201c,Moscow example.com'):
            with self.subTest(text=text):
                self.assertEqual(gp.parse_gping(text).locations, ["New York", "Moscow"])

    def test_unquoted_place_with_spaces_says_quotes_are_needed(self):
        with self.assertRaisesRegex(gp.GpingError, "needs quotes"):
            gp.parse_gping("from New York example.com")
        with self.assertRaisesRegex(gp.GpingError, "needs quotes"):
            gp.parse_gping("from Hong Kong limit 2 example.com:25")

    def test_dns_record_types_are_the_apis(self):
        self.assertNotIn("CAA", gp.DNS_RECORD_TYPES)
        api_enum = {"A", "AAAA", "ANY", "CNAME", "DNSKEY", "DS", "HTTPS", "MX", "NS", "NSEC", "PTR", "RRSIG",
                    "SOA", "TXT", "SRV", "SVCB"}   # DnsQueryType in api.globalping.io/v1/spec.yaml, 2026-12-04
        self.assertLessEqual(set(gp.DNS_RECORD_TYPES), api_enum)
        with self.assertRaises(gp.GpingError):
            gp.parse_gping("dns example.com CAA")

    def test_bad_input(self):
        for bad in ("", "from", "from RU", "limit 0 example.com", "limit 99 example.com", "limit x example.com",
                    "example.com:0", "example.com:70000", "ftp://example.com", "smtp://example.com",
                    "https://user:pw@example.com", "a b", "dns", "dns example.com:53", "dns example.com BOGUS",
                    "trace", "from RU;rm example.com", "limit 1 from RU,DE,NL example.com",
                    "from " + ",".join(f"P{i}" for i in range(9)) + " example.com"):
            with self.subTest(bad=bad), self.assertRaises(gp.GpingError):
                gp.parse_gping(bad)

    def test_request_bodies(self):
        body = gp.build_body(gp.parse_gping("from RU gluek.info:25"), "gluek.info")
        self.assertEqual(body["type"], "ping")
        self.assertEqual(body["measurementOptions"], {"protocol": "TCP", "port": 25, "packets": 3})
        self.assertEqual(body["locations"], [{"magic": "RU", "limit": 1}])
        self.assertNotIn("limit", body)  # per-location and global limit are mutually exclusive
        body = gp.build_body(gp.parse_gping("limit 6 from RU,DE example.com"), "example.com")
        self.assertEqual((body["limit"], body["locations"]), (6, [{"magic": "RU"}, {"magic": "DE"}]))
        body = gp.build_body(gp.parse_gping("https://example.com/x?y=1"), "example.com")
        self.assertEqual((body["type"], body["measurementOptions"]),
                         ("http", {"request": {"method": "HEAD", "path": "/x", "query": "y=1"}, "protocol": "HTTPS"}))
        body = gp.build_body(gp.parse_gping("dns example.com AAAA"), "example.com")
        self.assertEqual((body["type"], body["measurementOptions"]), ("dns", {"query": {"type": "AAAA"}}))
        self.assertEqual(gp.build_body(gp.parse_gping("trace example.com"), "example.com")["type"], "mtr")
        self.assertEqual(gp.build_body(gp.parse_gping("example.com"), "example.com")["type"], "ping")
        for kind_body in (body,):
            self.assertGreaterEqual(kind_body["timeout"], 5)
            self.assertLessEqual(kind_body["timeout"], 30)


class TestGuard(unittest.IsolatedAsyncioTestCase):
    async def refused(self, host, resolver=None):
        with self.assertRaises(gp.GuardError, msg=host):
            await gp.ensure_public_host(host, resolver=resolver or public_resolver("93.184.216.34"))

    async def test_each_refused_address_class(self):
        for ip in ("127.0.0.1", "127.1.2.3",                 # loopback
                   "10.0.0.5", "172.16.3.4", "192.168.1.1",  # private
                   "169.254.169.254", "169.254.1.1",          # link-local, cloud metadata
                   "100.64.0.1", "100.127.255.254",           # CGNAT
                   "0.0.0.0", "192.0.2.10", "198.51.100.7", "203.0.113.9",   # unspecified, documentation
                   "198.18.0.1",                              # benchmarking
                   "224.0.0.1", "255.255.255.255", "240.0.0.1",   # multicast, broadcast, reserved
                   "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1",   # v6 loopback, unspecified, link-local, ULA
                   "ff02::1", "2001:db8::1", "::ffff:10.0.0.1", "::ffff:127.0.0.1",   # multicast, doc, mapped v4
                   "2002:c0a8:0101::1",                       # 6to4 embedding 192.168.1.1
                   "fec0::1", "fec0:0:0:1::5"):               # deprecated site-local fec0::/10                      # 6to4 embedding 192.168.1.1
            await self.refused(ip)
            if ":" in ip:
                await self.refused(f"[{ip}]")

    async def test_public_addresses_pass(self):
        self.assertEqual(await gp.ensure_public_host("1.1.1.1"), "1.1.1.1")
        self.assertEqual(await gp.ensure_public_host("[2606:4700:4700::1111]"), "2606:4700:4700::1111")

    async def test_names(self):
        for name in ("localhost", "printer", "host.local", "db.internal", "nas.lan", "x.localdomain", "a.home.arpa",
                     "bad name.com", "-x.com", "x" * 64 + ".com"):
            await self.refused(name)
        self.assertEqual(await gp.ensure_public_host("Example.COM.", resolver=public_resolver()), "example.com")

    async def test_a_name_that_resolves_to_a_private_address_is_refused(self):
        await self.refused("intranet.example.com", public_resolver("10.1.2.3"))
        await self.refused("meta.example.com", public_resolver("169.254.169.254"))
        await self.refused("cgnat.example.com", public_resolver("100.64.1.1"))
        await self.refused("lo.example.com", public_resolver("::1"))

    async def test_every_address_is_checked_not_only_the_first(self):
        await self.refused("mixed.example.com", public_resolver("93.184.216.34", "192.168.0.10"))
        await self.refused("mixed6.example.com", public_resolver("93.184.216.34", "2606:2800:220:1::1", "fd00::5"))

    async def test_unresolvable_and_slow_names(self):
        async def nxdomain(host):
            raise OSError("no such host")
        await self.refused("nothing.example.com", nxdomain)

    async def test_dns_questions_may_name_a_domain_without_address_records(self):
        import socket
        for errno in (socket.EAI_NONAME, socket.EAI_NODATA):
            async def unresolved(host, errno=errno):
                raise socket.gaierror(errno, "no address")
            with self.subTest(errno=errno):
                self.assertEqual(await gp.ensure_public_host("mailonly.example.com", resolver=unresolved,
                                                             allow_unresolved=True), "mailonly.example.com")
                with self.assertRaises(gp.GuardError):   # not for the other commands
                    await gp.ensure_public_host("mailonly.example.com", resolver=unresolved)

        async def empty(host):
            return []
        self.assertEqual(await gp.ensure_public_host("mailonly.example.com", resolver=empty, allow_unresolved=True),
                         "mailonly.example.com")
        # but one that does resolve is still checked, and the syntax rules still apply
        with self.assertRaises(gp.GuardError):
            await gp.ensure_public_host("x.example.com", resolver=public_resolver("10.0.0.1"), allow_unresolved=True)
        with self.assertRaises(gp.GuardError):
            await gp.ensure_public_host("printer", resolver=empty, allow_unresolved=True)

    async def test_a_failed_lookup_is_not_an_unresolved_name(self):
        """A resolver timeout or SERVFAIL says nothing about where a split-horizon name points: refuse."""
        import socket
        failures = [socket.gaierror(socket.EAI_AGAIN, "try again"), socket.gaierror(socket.EAI_FAIL, "fail"),
                    OSError("network unreachable"), ConnectionRefusedError()]

        for exc in failures:
            async def broken(host, exc=exc):
                raise exc
            with self.subTest(exc=repr(exc)), self.assertRaises(gp.GuardError):
                await gp.ensure_public_host("db.corp.example.com", resolver=broken, allow_unresolved=True)

        async def hangs(host):
            await asyncio.sleep(30)
        with patch.object(gp, "GUARD_DNS_TIMEOUT", 0.05), self.assertRaises(gp.GuardError):
            await gp.ensure_public_host("slow.example.com", resolver=hangs, allow_unresolved=True)
        loop = asyncio.get_running_loop()

        async def default_resolver_fails(host, port, **kw):
            raise socket.gaierror(socket.EAI_AGAIN, "try again")
        with patch.object(loop, "getaddrinfo", default_resolver_fails), self.assertRaises(gp.GuardError):
            await gp.ensure_public_host("db.corp.example.com", allow_unresolved=True)

    async def test_empty_dns_answer_is_refused(self):
        async def empty(host):
            return []
        await self.refused("empty.example.com", empty)

    async def test_resolution_is_off_the_event_loop(self):
        loop = asyncio.get_running_loop()
        calls = []

        async def fake_getaddrinfo(host, port, **kw):
            calls.append((host, kw))
            return [(2, 1, 6, "", ("93.184.216.34", 0))]
        with patch.object(loop, "getaddrinfo", fake_getaddrinfo):
            self.assertEqual(await gp.ensure_public_host("example.com"), "example.com")
        self.assertEqual(len(calls), 1)

    async def test_default_resolver_checks_all_addresses(self):
        loop = asyncio.get_running_loop()

        async def fake_getaddrinfo(host, port, **kw):
            return [(2, 1, 6, "", ("93.184.216.34", 0)), (10, 1, 6, "", ("fd00::1", 0, 0, 0))]
        with patch.object(loop, "getaddrinfo", fake_getaddrinfo), self.assertRaises(gp.GuardError):
            await gp.ensure_public_host("example.com")

    def test_is_public_ip_unit(self):
        self.assertTrue(gp.is_public_ip(ipaddress.ip_address("8.8.8.8")))
        self.assertFalse(gp.is_public_ip(ipaddress.ip_address("100.64.0.1")))


class TestBudget(unittest.TestCase):
    def test_blocks_and_recovers(self):
        now = [0.0]
        budget = gp.Budget(clock=lambda: now[0])
        budget.reserve(150, limit=200)
        now[0] = 1000
        budget.reserve(50, limit=200)
        with self.assertRaises(gp.BudgetExceeded):
            budget.reserve(1, limit=200)
        self.assertEqual(budget.used(), 200)
        now[0] = 3599
        with self.assertRaises(gp.BudgetExceeded):
            budget.reserve(1, limit=200)
        now[0] = 3601   # the first 150 slid out
        budget.reserve(1, limit=200)
        self.assertEqual(budget.used(), 51)

    def test_refund(self):
        budget = gp.Budget(clock=lambda: 0.0)
        entry = budget.reserve(4, limit=10)
        budget.refund(entry, keep=3)
        self.assertEqual(budget.used(), 3)
        entry2 = budget.reserve(2, limit=10)
        budget.refund(entry2)
        self.assertEqual(budget.used(), 3)

    def test_default_is_well_under_the_api_limit(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("GLOBALPING_BUDGET_PER_HOUR", None)
            self.assertEqual(gp.hourly_budget(), 200)
        with patch.dict(os.environ, {"GLOBALPING_BUDGET_PER_HOUR": "40"}):
            self.assertEqual(gp.hourly_budget(), 40)
        with patch.dict(os.environ, {"GLOBALPING_BUDGET_PER_HOUR": "junk"}):
            self.assertEqual(gp.hourly_budget(), 200)

    def test_429_block(self):
        now = [0.0]
        budget = gp.Budget(clock=lambda: now[0])
        budget.block_for(120)
        with self.assertRaises(gp.BudgetExceeded):
            budget.reserve(1, limit=200)
        now[0] = 121
        budget.reserve(1, limit=200)


def ping_doc(status="finished", countries=("RU", "DE")):
    results = []
    for country in countries:
        if status == "finished":
            result = {"status": "finished", "rawOutput": "x", "resolvedAddress": "1.2.3.4",
                      "resolvedHostname": "1.2.3.4", "timings": [{"rtt": 20.4}],
                      "stats": {"min": 20.1, "avg": 20.4, "max": 21, "total": 3, "rcv": 3, "drop": 0, "loss": 0}}
        else:
            result = {"status": status, "rawOutput": "in progress"}
        results.append({
            "probe": {"continent": "EU", "region": "x", "country": country, "state": None, "city": "Berlin",
                      "asn": 3320, "network": "Deutsche *Telekom* `AG`", "latitude": 1, "longitude": 1,
                      "tags": [], "resolvers": []},
            "result": result})
    return {"id": "abc12345XYZ", "type": "ping", "status": "finished" if status == "finished" else "in-progress",
            "probesCount": len(results), "results": results}


class FakeClient(gp.Client):
    """The API as a script: create answers with `create_reply`, GETs answer from `docs` (the last one repeats)."""

    def __init__(self, docs, create_reply=(202, {"X-RateLimit-Remaining": "240"}, {"id": "abc12345XYZ", "probesCount": 2}),
                 token="secret-token"):
        self.sleeps = []

        async def fake_sleep(seconds):
            self.sleeps.append(seconds)
        clock_value = [0.0]

        def clock():
            return clock_value[0] + sum(self.sleeps)
        super().__init__(token=token, sleep=fake_sleep, clock=clock)
        self.docs, self.create_reply, self.requests = list(docs), create_reply, []

    async def request(self, method, path, json_body=None):
        self.requests.append((method, path, json_body))
        if method == "POST":
            return self.create_reply
        doc = self.docs.pop(0) if len(self.docs) > 1 else self.docs[0]
        return 200, {}, doc


class TestRun(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.budget = gp.Budget()
        gp._in_flight = 0

    async def run_cmd(self, payload, client, **kw):
        return await gp.run_gping(payload, client=client, resolver=public_resolver(), budget=self.budget, **kw)

    async def test_exactly_one_create_and_a_bounded_number_of_polls(self):
        client = FakeClient([ping_doc("in-progress"), ping_doc("in-progress"), ping_doc("finished")])
        text = await self.run_cmd("from RU,DE example.com", client)
        self.assertEqual(client.creates, 1)
        self.assertEqual([r[0] for r in client.requests].count("POST"), 1)
        self.assertEqual(client.polls, 3)
        self.assertEqual(client.sleeps, [1.0, 1.0])     # the pause follows each answer, never below 0.5 s
        self.assertIn("RU", text)
        self.assertIn("20 ms", text)

    async def test_a_measurement_that_never_finishes_stops_at_the_deadline(self):
        client = FakeClient([ping_doc("in-progress")])
        text = await self.run_cmd("example.com", client)
        self.assertEqual(client.creates, 1)
        self.assertLessEqual(client.polls, 20)
        self.assertGreaterEqual(min(client.sleeps), 1.0)
        self.assertLess(client.polls / (sum(client.sleeps) or 1), 1.01)   # at most about one GET a second
        self.assertIn("no result yet", text)

    async def test_polling_never_exceeds_the_api_rate(self):
        client = FakeClient([ping_doc("in-progress")])
        await self.run_cmd("trace example.com", client)
        self.assertTrue(all(s >= 1.0 for s in client.sleeps))
        self.assertLessEqual(client.polls, 25)

    async def test_budget_blocks_extra_calls(self):
        client = FakeClient([ping_doc("finished")])
        with patch.dict(os.environ, {"GLOBALPING_BUDGET_PER_HOUR": "5"}):
            await self.run_cmd("from RU,DE example.com", client)           # 2 of 5
            await self.run_cmd("from RU,DE,NL example.com", client)        # asked 3, the API ran 2: 4 of 5
            self.assertEqual(client.creates, 2)
            before = len(client.requests)
            with self.assertRaises(gp.BudgetExceeded):
                await self.run_cmd("from RU,DE example.com", client)       # needs 2, 1 left
            self.assertEqual(len(client.requests), before)                 # no API call at all
            self.assertEqual(client.creates, 2)

    async def test_default_mix_costs_four_tests(self):
        client = FakeClient([ping_doc("finished")], create_reply=(202, {}, {"id": "abc12345XYZ", "probesCount": 4}))
        await self.run_cmd("example.com", client)
        self.assertEqual(self.budget.used(), 4)

    async def test_failed_request_refunds_the_budget(self):
        client = FakeClient([ping_doc()], create_reply=(422, {}, {"error": {"type": "no_probes_found", "message": "No matching probes"}}))
        with self.assertRaisesRegex(gp.GpingError, "No matching probes"):
            await self.run_cmd("from Atlantis example.com", client)
        self.assertEqual(self.budget.used(), 0)

    async def test_http_429_message_and_block(self):
        client = FakeClient([ping_doc()], create_reply=(429, {"Retry-After": "600"}, {"error": {"type": "rate_limit_exceeded"}}), token="")
        with self.assertRaises(gp.GpingError) as cm:
            await self.run_cmd("example.com", client)
        text = str(cm.exception)
        self.assertIn("429", text)
        self.assertIn("10 min", text)
        self.assertIn("GLOBALPING_TOKEN", text)       # no token configured: suggest one
        self.assertEqual(self.budget.used(), 0)
        # and no further call is made while the API said wait
        before = len(client.requests)
        with self.assertRaises(gp.BudgetExceeded):
            await self.run_cmd("example.com", client)
        self.assertEqual(len(client.requests), before)

    async def test_guard_runs_before_any_api_call(self):
        client = FakeClient([ping_doc()])
        for payload in ("10.0.0.1", "from RU localhost:22", "https://192.168.1.1/", "dns intranet.local", "[::1]:25"):
            with self.subTest(payload=payload), self.assertRaises(gp.GuardError):
                await self.run_cmd(payload, client)
        with self.assertRaises(gp.GuardError):
            await gp.run_gping("x.example.com", client=client, resolver=public_resolver("10.9.9.9"), budget=self.budget)
        self.assertEqual(client.requests, [])
        self.assertEqual(self.budget.used(), 0)

    async def test_token_only_in_the_header_and_never_in_text_or_logs(self):
        client = FakeClient([ping_doc()], token="tok-SECRET-123")
        with self.assertLogs("deltachat_uptime.globalping", level="DEBUG") as logs:
            gp.logger.debug("start")
            text = await self.run_cmd("from RU,DE example.com", client)
        self.assertNotIn("tok-SECRET-123", text)
        self.assertNotIn("tok-SECRET-123", "\n".join(logs.output))
        self.assertNotIn("tok-SECRET-123", repr(client.requests))
        # the real transport builds the header from the environment only
        captured = {}

        class Resp:
            status, headers = 202, {}
            async def json(self, **kw):
                return {}
            async def __aenter__(self):
                return self
            async def __aexit__(self, *a):
                return False

        class Session:
            def __init__(self, **kw):
                captured["headers"] = kw.get("headers")
            async def __aenter__(self):
                return self
            async def __aexit__(self, *a):
                return False
            def request(self, *a, **kw):
                captured["url"] = a[1]
                return Resp()
        with patch.object(gp.aiohttp, "ClientSession", Session):
            await gp.Client(token="tok-SECRET-123").request("POST", "/v1/measurements", {})
            self.assertEqual(captured["headers"]["Authorization"], "Bearer tok-SECRET-123")
            await gp.Client(token="").request("POST", "/v1/measurements", {})
            self.assertNotIn("Authorization", captured["headers"])
        self.assertTrue(captured["url"].startswith("https://api.globalping.io/"))

    async def test_token_comes_from_the_environment(self):
        with patch.dict(os.environ, {"GLOBALPING_TOKEN": " abc "}):
            self.assertTrue(gp.Client().has_token)
        with patch.dict(os.environ, {"GLOBALPING_TOKEN": ""}):
            self.assertFalse(gp.Client().has_token)

    async def test_one_session_for_the_whole_run(self):
        sessions = []
        calls = []
        docs = [ping_doc("in-progress"), ping_doc("in-progress"), ping_doc("finished")]

        class Resp:
            def __init__(self, status, data):
                self.status, self.headers, self._data = status, {}, data
            async def json(self, **kw):
                return self._data
            async def __aenter__(self):
                return self
            async def __aexit__(self, *a):
                return False

        class Session:
            def __init__(self, **kw):
                self.closed = False
                sessions.append(self)
            async def close(self):
                self.closed = True
            def request(self, method, url, **kw):
                calls.append(method)
                if method == "POST":
                    return Resp(202, {"id": "abc12345XYZ", "probesCount": 2})
                return Resp(200, docs.pop(0) if len(docs) > 1 else docs[0])

        async def no_sleep(seconds):
            pass
        client = gp.Client(token="t", sleep=no_sleep)
        with patch.object(gp.aiohttp, "ClientSession", Session):
            await self.run_cmd("from RU,DE example.com", client)
        self.assertEqual(calls, ["POST", "GET", "GET", "GET"])
        self.assertEqual(len(sessions), 1)
        self.assertTrue(sessions[0].closed)

    async def test_slot_is_taken_before_the_dns_lookup_and_always_released(self):
        started, release = [], asyncio.Event()

        async def slow_resolver(host):
            started.append(host)
            await release.wait()
            return ["93.184.216.34"]
        client = FakeClient([ping_doc("finished")])
        tasks = [asyncio.create_task(gp.run_gping("example.com", client=client, resolver=slow_resolver,
                                                  budget=self.budget)) for _ in range(gp.MAX_IN_FLIGHT)]
        await asyncio.sleep(0.05)
        self.assertEqual(len(started), gp.MAX_IN_FLIGHT)
        # a burst beyond the cap never reaches the resolver
        for _ in range(5):
            with self.assertRaisesRegex(gp.GpingError, "running already"):
                await gp.run_gping("example.com", client=client, resolver=slow_resolver, budget=self.budget)
        self.assertEqual(len(started), gp.MAX_IN_FLIGHT)
        release.set()
        await asyncio.gather(*tasks)
        self.assertEqual(gp._in_flight, 0)

    async def test_slot_is_released_on_every_path(self):
        client = FakeClient([ping_doc("finished")])
        async def broken(host):
            raise OSError("down")
        for payload, resolver in (("example.com", broken), ("10.0.0.1", None), ("", None), ("from", None),
                                  ("example.com", public_resolver("10.0.0.1"))):
            with self.subTest(payload=payload), self.assertRaises(gp.GpingError):
                await gp.run_gping(payload, client=client, resolver=resolver, budget=self.budget)
            self.assertEqual(gp._in_flight, 0)
        with patch.dict(os.environ, {"GLOBALPING_BUDGET_PER_HOUR": "1"}), self.assertRaises(gp.BudgetExceeded):
            await self.run_cmd("example.com", client)
        self.assertEqual(gp._in_flight, 0)
        client2 = FakeClient([ping_doc()], create_reply=(429, {"Retry-After": "60"}, {}))
        with self.assertRaises(gp.RateLimited):
            await self.run_cmd("example.com", client2)
        self.assertEqual(gp._in_flight, 0)

    async def test_concurrency_cap(self):
        gp._in_flight = gp.MAX_IN_FLIGHT
        try:
            client = FakeClient([ping_doc()])
            with self.assertRaisesRegex(gp.GpingError, "running already"):
                await self.run_cmd("example.com", client)
            self.assertEqual(client.requests, [])
        finally:
            gp._in_flight = 0


class TestFormat(unittest.TestCase):
    def req(self, text):
        return gp.parse_gping(text)

    def test_ping_lines_and_markup_is_stripped(self):
        text = gp.format_reply(self.req("from RU,DE example.com"), ping_doc())
        self.assertIn("• 🇷🇺 **RU Berlin** · AS3320 Deutsche Telekom AG: 🟢 20 ms", text)
        self.assertNotIn("`AG`", text)
        self.assertNotIn("*Telekom*", text)

    def test_tcp_down_and_failed_probe(self):
        doc = ping_doc()
        doc["results"][0]["result"]["stats"].update(rcv=0, loss=100, avg=None)
        doc["results"][1]["result"] = {"status": "failed", "rawOutput": "getaddrinfo ENOTFOUND\nx"}
        text = gp.format_reply(self.req("from RU,DE example.com:25"), doc)
        self.assertIn("🔴 no reply (TCP port 25, 100% loss)", text)
        self.assertIn("🔴 getaddrinfo ENOTFOUND x", text)

    def test_http(self):
        doc = ping_doc()
        for item, code in zip(doc["results"], (200, 503)):
            item["result"] = {"status": "finished", "rawOutput": "", "statusCode": code,
                              "statusCodeName": "OK" if code == 200 else "Service Unavailable",
                              "timings": {"total": 123}}
        text = gp.format_reply(self.req("from RU,DE https://example.com"), doc)
        self.assertIn("🟢 200 OK · 123 ms", text)
        self.assertIn("🔴 503 Service Unavailable · 123 ms", text)

    def test_dns_answers_and_difference_note(self):
        doc = ping_doc()
        for item, ip in zip(doc["results"], ("93.184.216.34", "10.10.34.35")):
            item["result"] = {"status": "finished", "rawOutput": "", "statusCode": 0, "statusCodeName": "NOERROR",
                              "resolver": "77.88.8.8", "timings": {"total": 12},
                              "answers": [{"name": "example.com", "type": "A", "ttl": 60, "class": "IN", "value": ip}]}
        text = gp.format_reply(self.req("from RU,DE dns example.com"), doc)
        self.assertIn("93.184.216.34 · 77.88.8.8 · 12 ms", text)
        self.assertIn("10.10.34.35", text)
        self.assertIn("different answers", text)
        doc["results"][1]["result"]["answers"] = doc["results"][0]["result"]["answers"]
        self.assertNotIn("different answers", gp.format_reply(self.req("from RU,DE dns example.com"), doc))

    def test_trace(self):
        hops = [{"resolvedAddress": f"10.0.0.{i}", "resolvedHostname": "", "asn": [3320],
                 "stats": {"rcv": 3 if i < 4 else 0, "avg": 5.0 * i, "loss": 0 if i < 4 else 100}, "timings": []}
                for i in range(1, 7)]
        doc = ping_doc()
        for item in doc["results"]:
            item["result"] = {"status": "finished", "rawOutput": "", "hops": hops, "resolvedAddress": "1.2.3.4"}
        text = gp.format_reply(self.req("from RU,DE trace example.com"), doc)
        self.assertIn("🔴 stops after hop 3 (6 hops), last reply 10.0.0.3 AS3320", text)

    def test_footer_with_budget(self):
        text = gp.format_reply(self.req("example.com"), ping_doc(), used=4, budget=200, remaining=240)
        self.assertIn("budget 4/200 tests this hour", text)
        self.assertIn("API: 240 left", text)

    def test_hostile_text_cannot_inject_markup_or_flood(self):
        doc = ping_doc()
        doc["results"][0]["probe"]["network"] = "[click](http://evil) **x** \x00\x1b" + "A" * 500
        text = gp.format_reply(self.req("from RU,DE example.com"), doc)
        self.assertNotIn("](", text)
        self.assertNotIn("\x1b", text)
        self.assertLess(len(text), 1500)


if __name__ == "__main__":
    unittest.main()
