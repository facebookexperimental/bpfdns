# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This software may be used and distributed according to the terms of the
# GNU General Public License version 2.

import contextlib
import io
import json
import os
import tempfile
import threading
import time
import unittest
from unittest import mock

from .. import service_watcher as sw
from .fake_apiserver import bookmark, eps, FakeApi, ns, svc


def wait_for(condition, timeout=5.0):
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.01)
    return True


def parse_args(*flags):
    return sw.parse_args(["--apiserver=http://localhost", *flags])


def expected(*services):
    return {
        f"{s}.ns.svc.cluster.local": {"A": ["10.96.0.10"], "ttl": 5} for s in services
    }


class RenderTest(unittest.TestCase):
    def render(self, service, *flags):
        args = parse_args("--cluster_domain=Cluster.Local.", *flags)
        rendered = sw.Watcher(args).render(service)
        return rendered and rendered[1:3]

    def test_records(self):
        cases = {
            "v4": (["10.96.0.10"], {"A": ["10.96.0.10"]}),
            "v6": (["FD00:0::0A"], {"AAAA": ["fd00::a"]}),
            "dual": (
                ["fd00::1", "10.96.0.1"],
                {"A": ["10.96.0.1"], "AAAA": ["fd00::1"]},
            ),
            "headless": (["None"], None),
            "invalid": (["10.96.0.1", "fd00::zz"], None),
            "scoped": (["fd00::1%eth0"], None),
            "too_many": ([f"10.96.0.{i}" for i in range(1, sw.MAX_RECORDS + 2)], None),
        }
        for name, (ips, records) in cases.items():
            with self.subTest(name):
                want = records and (
                    f"{name}.ns.svc.cluster.local",
                    dict(records, ttl=5),
                )
                self.assertEqual(self.render(svc("ns", name, ips)), want)

    def test_skipped_services(self):
        legacy = svc("ns", "legacy")
        del legacy["spec"]["clusterIPs"]
        self.assertEqual(
            self.render(legacy, "--ttl=30")[1], {"A": ["10.96.0.10"], "ttl": 30}
        )
        self.assertIsNone(self.render(svc("ns", "ext", None, "ExternalName")))
        self.assertIsNone(self.render(svc("ns", "", ["10.96.0.10"])))
        excluded = svc("kube-system", "dns")
        self.assertIsNone(self.render(excluded, "--exclude_namespaces=a,kube-system"))

    def test_name_length(self):
        long_svc = svc("n" * 63, "s" * 63)
        domain = "x" * 60 + "." + "y" * 60  # the name is 253 bytes, 255 in wire format
        self.assertIsNotNone(self.render(long_svc, f"--cluster_domain={domain}"))
        self.assertIsNone(self.render(long_svc, f"--cluster_domain={domain}y"))


class ParseArgsTest(unittest.TestCase):
    def domain(self, resolv_conf):
        with tempfile.NamedTemporaryFile("w") as f:
            f.write(resolv_conf)
            f.flush()
            return parse_args(f"--resolv_conf={f.name}").cluster_domain

    def test_cluster_domain_from_search(self):
        conf = "nameserver 10.96.0.10\nsearch b.svc.Corp.K8s. svc.corp.k8s corp.k8s\n"
        self.assertEqual(self.domain(conf + "options ndots:5\n"), "corp.k8s")
        conf = "search svc.svc.cluster.local svc.cluster.local cluster.local ec2\n"
        self.assertEqual(self.domain(conf), "cluster.local")

    def test_cluster_domain_missing(self):
        for conf in (
            "nameserver 10.0.0.1\n",
            "search svc.cluster.local cluster.local\n",
        ):
            with self.subTest(conf), contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertRaises(SystemExit, self.domain, conf)
                self.assertIn("set --cluster_domain", err.getvalue())


class WatchTest(unittest.TestCase):
    def setUp(self):
        self.api = FakeApi()
        self.addCleanup(self.api.close)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.names_file = os.path.join(tmp.name, "names.json")
        self.heartbeat_file = os.path.join(tmp.name, "heartbeat")
        self.token_file = os.path.join(tmp.name, "token")
        self.set_token("t1")
        self.go = threading.Event()

    def set_token(self, token):
        with open(self.token_file, "w") as f:
            f.write(token + "\n")

    def start(self, *flags, **attrs):
        self.w = sw.Watcher(
            parse_args(
                f"--apiserver={self.api.url}",
                f"--token_file={self.token_file}",
                f"--json_file_path={self.names_file}",
                f"--heartbeat_file={self.heartbeat_file}",
                "--cluster_domain=cluster.local",
                *flags,
            )
        )
        fast = {"debounce": 0.05, "max_delay": 0.3, "beat_interval": 0.05, "tick": 0.01}
        for name, value in dict(fast, backoff_cap=0.2, page_size=2, **attrs).items():
            setattr(self.w, name, value)
        thread = threading.Thread(target=self.w.run, daemon=True)
        thread.start()

        def stop():
            self.w.stop.set()
            self.api.closed.set()
            thread.join(5)

        self.addCleanup(stop)

    def names(self):
        with contextlib.suppress(FileNotFoundError), open(self.names_file) as f:
            return json.load(f)

    def watches(self):
        return [params for _, params, _ in self.api.requests if "watch" in params]

    def test_streaming_list(self):
        self.api.add(svc("ns", "web"), svc("ns", "headless", ["None"]))
        self.api.add(svc("ns", "ext", None, "ExternalName"))
        self.api.watches = [[("initial",), ("synced",)]]
        self.start()
        self.assertTrue(wait_for(lambda: len(self.watches()) == 2))
        self.assertTrue(wait_for(lambda: self.names() == expected("web")))
        first, second = self.watches()
        self.assertIn(int(first.pop("timeoutSeconds")), range(240, 361))
        self.assertEqual(
            first,
            {
                "watch": "1",
                "sendInitialEvents": "true",
                "resourceVersionMatch": "NotOlderThan",
                "allowWatchBookmarks": "true",
                "fieldSelector": "spec.clusterIP!=None,spec.type!=ExternalName",
            },
        )
        self.assertEqual(second["resourceVersion"], "100")
        self.assertNotIn("sendInitialEvents", second)

    def test_events(self):
        self.api.add(svc("ns", "a"))
        b = svc("ns", "b", rv="101")
        self.api.watches = [
            [("initial",), ("synced",), ("event", "ADDED", b), ("wait", self.go)]
            + [("event", "MODIFIED", svc("ns", "a", None, "ExternalName", rv="102"))]
            + [("sleep", 0.5), ("event", "DELETED", svc("ns", "b", rv="103"))]
            + [("hang",)]
        ]
        self.start()
        self.assertTrue(wait_for(lambda: self.names() == expected("a", "b")))
        self.go.set()
        self.assertTrue(wait_for(lambda: self.names() == expected("b")))
        self.assertTrue(wait_for(lambda: self.names() == {}))
        self.assertEqual(self.w.rv, "103")

    def test_cap_keeps_oldest(self):
        self.api.add(svc("ns", "zzz", ctime="2025-01-01T00:00:00Z"))
        self.api.add(svc("ns", "mmm", ctime="2025-06-01T00:00:00Z"))
        new = svc("ns", "aaa", rv="101", ctime="2026-12-01T00:00:00Z")
        self.api.watches = [
            [("initial",), ("synced",), ("event", "ADDED", new), ("hang",)]
        ]
        self.start("--max_names=2")
        self.assertTrue(wait_for(lambda: len(self.w.state) == 3 and not self.w.pending))
        self.assertEqual(self.names(), expected("mmm", "zzz"))

    def test_nothing_written_before_initial_events_end(self):
        self.api.add(svc("ns", "web"))
        self.api.watches = [[("initial",), ("wait", self.go), ("synced",), ("hang",)]]
        self.start()
        self.assertTrue(wait_for(lambda: self.w.initial))
        time.sleep(0.5)
        self.assertIsNone(self.names())
        self.assertFalse(os.path.exists(self.heartbeat_file))
        self.go.set()
        self.assertTrue(wait_for(lambda: self.names() == expected("web")))
        self.assertTrue(wait_for(lambda: os.path.exists(self.heartbeat_file)))

    def test_same_bytes_not_rewritten(self):
        self.api.add(svc("ns", "a"))
        annotated = svc("ns", "a", rv="101")
        annotated["metadata"]["annotations"] = {"x": "y"}
        self.api.watches = [
            [
                ("initial",),
                ("synced",),
                ("wait", self.go),
                ("event", "MODIFIED", annotated),
            ]
            + [("event", "ADDED", svc("ns", "b", rv="102"))]
            + [("event", "DELETED", svc("ns", "b", rv="103")), ("hang",)]
        ]
        with mock.patch.object(sw, "write_atomic", wraps=sw.write_atomic) as write:
            self.start()
            self.assertTrue(wait_for(lambda: self.names() == expected("a")))
            self.go.set()
            self.assertTrue(wait_for(lambda: self.w.rv == "103" and not self.w.pending))
            self.assertEqual(write.call_count, 1)

    def test_debounce_and_max_delay(self):
        burst = [
            ("event", "ADDED", svc("ns", f"b{i}", rv=f"{200 + i}")) for i in range(50)
        ]
        churn = []
        for i in range(40):
            churn += [
                ("event", "ADDED", svc("ns", f"c{i}", rv=f"{300 + i}")),
                ("sleep", 0.05),
            ]
        script = (
            [("initial",), ("synced",), ("sleep", 0.5)] + burst + [("wait", self.go)]
        )
        self.api.watches = [script + churn + [("hang",)]]
        with mock.patch.object(sw, "write_atomic", wraps=sw.write_atomic) as write:
            self.start(debounce=0.2, max_delay=0.5)
            self.assertTrue(wait_for(lambda: len(self.names() or ()) == 50))
            time.sleep(0.3)
            self.assertEqual(write.call_count, 2)
            self.go.set()
            self.assertTrue(wait_for(lambda: 50 < len(self.names()) < 90))
            self.assertTrue(wait_for(lambda: len(self.names()) == 90))
            self.assertLessEqual(write.call_count, 2 + 6)

    def test_expired_event_relists(self):
        self.api.add(svc("ns", "old"))
        expired = {"kind": "Status", "code": 410, "message": "too old resource version"}
        self.api.watches = [[("initial",), ("synced",), ("wait", self.go)]]
        self.api.watches[0].append(("event", "ERROR", expired))
        self.start()
        self.assertTrue(wait_for(lambda: self.names() == expected("old")))
        self.api.services = {}
        self.api.add(svc("ns", "new"))
        self.go.set()
        self.assertTrue(wait_for(lambda: self.names() == expected("new")))
        self.assertEqual(
            [w.get("sendInitialEvents") for w in self.watches()], ["true"] * 2
        )

    def test_expired_watch_relists(self):
        self.api.watches = [[("initial",), ("synced",)], [("status", 410)]]
        self.start()
        self.assertTrue(wait_for(lambda: len(self.watches()) == 3))
        initial = [w.get("sendInitialEvents") for w in self.watches()]
        self.assertEqual(initial, ["true", None, "true"])

    def test_retry_after(self):
        self.api.add(svc("ns", "web"))
        self.api.watches = [[("status", 429, 1)]]
        self.start()
        self.assertTrue(wait_for(lambda: self.names() == expected("web")))
        (first, params1, _), (second, params2, _) = self.api.requests[:2]
        self.assertGreaterEqual(second - first, 1.0)
        self.assertEqual(
            params1, dict(params2, timeoutSeconds=params1["timeoutSeconds"])
        )

    def check_backoff_grows(self, failing_watch):
        self.api.watches = [[("initial",), ("synced",), ("wait", self.go)]]
        self.api.watches += [failing_watch] * 4
        self.start()
        self.w.backoff_cap = 30.0
        self.go.set()
        self.assertTrue(wait_for(lambda: len(self.watches()) == 5, timeout=10))
        times = [t for t, params, _ in self.api.requests if "watch" in params]
        # Only the third failure in a row waits 1-2 s.
        self.assertGreater(times[4] - times[3], 0.9)
        self.assertGreater(times[4] - times[3], times[2] - times[1])

    def test_backoff_after_empty_watches(self):
        self.check_backoff_grows([])

    def test_backoff_after_error_events(self):
        self.check_backoff_grows([("event", "ERROR", {"code": 500, "message": "x"})])

    def test_dead_watch_read_timeout(self):
        self.start(read_timeout=0.5)
        self.assertTrue(wait_for(lambda: len(self.watches()) >= 2))
        self.assertEqual(self.watches()[1]["resourceVersion"], "100")

    def test_token_read_per_connection(self):
        self.api.watches = [[("initial",), ("synced",), ("wait", self.go)]]
        self.start()
        self.assertTrue(wait_for(lambda: self.names() is not None))
        self.set_token("t2")
        self.go.set()
        self.assertTrue(wait_for(lambda: len(self.api.requests) == 2))
        tokens = [auth for _, _, auth in self.api.requests]
        self.assertEqual(tokens, ["Bearer t1", "Bearer t2"])

    def heartbeat_age(self):
        return time.time() - os.stat(self.heartbeat_file).st_mtime

    def test_heartbeat_while_api_alive(self):
        beats = [x for i in range(8) for x in (("sleep", 0.2), bookmark(f"{101 + i}"))]
        self.api.watches = [[("initial",), ("synced",)] + beats + [("hang",)]]
        self.start("--max_stale_s=0.5")
        self.assertTrue(wait_for(lambda: os.path.exists(self.heartbeat_file)))
        time.sleep(1.2)
        self.assertLess(self.heartbeat_age(), 0.3)
        self.assertTrue(wait_for(lambda: self.heartbeat_age() > 0.6))
        time.sleep(0.3)
        self.assertGreater(self.heartbeat_age(), 0.9)

    def test_heartbeat_pauses_during_relist(self) -> None:
        finish_relist = threading.Event()
        self.api.add(svc("ns", "old"))
        self.api.watches = [
            [
                ("initial",),
                ("synced",),
                ("wait", self.go),
                ("event", "ERROR", {"code": 410, "message": "expired"}),
            ],
            [
                ("event", "ADDED", svc("ns", "new", rv="101")),
                bookmark("101"),
                ("wait", finish_relist),
                ("synced",),
                ("hang",),
            ],
        ]
        self.start("--max_stale_s=2")
        self.assertTrue(wait_for(lambda: os.path.exists(self.heartbeat_file)))
        self.go.set()
        self.assertTrue(wait_for(lambda: self.w.initial))
        last_beat = os.stat(self.heartbeat_file).st_mtime_ns

        def heartbeat_advanced() -> bool:
            return os.stat(self.heartbeat_file).st_mtime_ns != last_beat

        self.assertFalse(wait_for(heartbeat_advanced, timeout=0.3))
        self.assertEqual(self.names(), expected("old"))

        finish_relist.set()
        self.assertTrue(wait_for(heartbeat_advanced))
        self.assertEqual(self.names(), expected("new"))

    def test_no_heartbeat_from_reconnects_alone(self):
        error = ("event", "ERROR", {"code": 500, "message": "scripted"})
        # Then every watch hangs until the read timeout.
        self.api.watches = [[("initial",), ("synced",)], [error], [error]]
        self.start("--max_stale_s=0.5", read_timeout=0.2)
        self.assertTrue(wait_for(lambda: os.path.exists(self.heartbeat_file)))
        self.assertTrue(wait_for(lambda: self.heartbeat_age() > 0.6))
        self.assertGreaterEqual(len(self.watches()), 4)

    def check_fallback(self, script, **attrs):
        self.api.add(svc("ns", "s0"), svc("ns", "s1"), svc("ns", "s2"))
        self.api.watches = [script, script]
        self.start(**attrs)
        self.assertTrue(wait_for(lambda: len(self.watches()) == 3))
        lists = [p for _, p, _ in self.api.requests if "watch" not in p]
        self.assertEqual(lists, [{"limit": "2"}, {"limit": "2", "continue": "2"}])
        self.assertEqual(self.watches()[2]["resourceVersion"], "100")
        self.assertNotIn("fieldSelector", self.watches()[2])
        self.assertTrue(wait_for(lambda: self.names() == expected("s0", "s1", "s2")))

    def test_fallback_when_streaming_list_ends_early(self):
        self.check_fallback([("initial",)])

    def test_fallback_when_streaming_list_stalls(self):
        self.check_fallback([("initial",), ("hang",)], initial_timeout=0.3)

    def test_rejected_streaming_list_and_expired_continue(self):
        page = {"metadata": {"continue": "2"}, "items": [svc("ns", "s0")]}
        expired = (410, {"code": 410, "message": "continue parameter is too old"})
        self.api.lists = [(200, page), expired]
        self.api.watches = [[("status", 422)], [("status", 410)]]
        self.api.add(svc("ns", "s0"), svc("ns", "s1"))
        self.start()
        self.assertTrue(wait_for(lambda: len(self.watches()) == 3))
        lists = [p.get("continue") for _, p, _ in self.api.requests if "watch" not in p]
        self.assertEqual(lists, [None, "2", None, None])
        self.assertTrue(wait_for(lambda: self.names() == expected("s0", "s1")))

    def test_transient_errors_keep_streaming_lists(self):
        self.api.add(svc("ns", "web"))
        expired = {"code": 410, "message": "too old resource version"}
        error = {"code": 500, "message": "scripted"}
        self.api.watches = [[("initial",), ("synced",), ("event", "ERROR", expired)]]
        self.api.watches += [[("status", 503)], [("status", 403)]]
        self.api.watches += [[("event", "ERROR", error)], [("initial",)]]
        self.start()
        self.assertTrue(wait_for(lambda: len(self.watches()) == 6))
        self.assertTrue(wait_for(lambda: self.names() == expected("web")))
        self.assertTrue(self.w.streaming)
        self.assertEqual([p for _, p, _ in self.api.requests if "watch" not in p], [])
        initial = [w.get("sendInitialEvents") for w in self.watches()]
        self.assertEqual(initial, ["true"] * 6)

    def test_zone_watches_every_service(self):
        self.api.add(svc("ns", "web"), svc("ns", "headless", ["None"]))
        self.start("--zone")
        self.assertTrue(
            wait_for(
                lambda: (self.names() or {}).get("headless.ns.svc.cluster.local")
                == {"ttl": 5}
            )
        )
        self.assertNotIn("fieldSelector", self.watches()[0])

    def test_zone_watches_endpointslices(self):
        self.api.add(svc("ns", "db", ["None"]))
        self.api.add(
            eps("ns", "db", "db-1", [{"addresses": ["10.0.0.1"], "hostname": "db-0"}])
        )
        self.api.slice_watches = [
            [("initial",), ("wait", self.go), ("synced",), ("hang",)]
        ]
        self.start("--zone")
        self.assertTrue(wait_for(lambda: self.w.synced and self.w.slices.initial))
        time.sleep(0.3)
        self.assertIsNone(self.names())
        self.assertFalse(os.path.exists(self.heartbeat_file))
        self.go.set()
        db0 = {"A": ["10.0.0.1"], "ttl": 5}
        self.assertTrue(
            wait_for(
                lambda: (self.names() or {}).get("db-0.db.ns.svc.cluster.local") == db0
            )
        )
        self.assertTrue(wait_for(lambda: os.path.exists(self.heartbeat_file)))
        _, params, _ = self.api.slice_requests[0]
        self.assertEqual(params["labelSelector"], "service.kubernetes.io/headless")

    def test_zone_answers_every_namespace(self):
        self.api.add(svc("ns", "web"), ns("ns"), ns("kube-public"))
        self.api.namespace_watches = [
            [("initial",), ("synced",), ("wait", self.go)]
            + [("event", "DELETED", ns("kube-public", rv="101")), ("hang",)]
        ]
        self.start("--zone")
        zone = {
            "svc.cluster.local": {"zone": True},
            "ns.svc.cluster.local": {},
            **expected("web"),
        }
        public = {"kube-public.svc.cluster.local": {}}
        self.assertTrue(wait_for(lambda: self.names() == {**zone, **public}))
        self.go.set()
        self.assertTrue(wait_for(lambda: self.names() == zone))

    def test_zone_waits_for_namespaces(self):
        self.api.add(svc("ns", "web"), ns("kube-public"))
        self.api.namespace_watches = [
            [("initial",), ("wait", self.go), ("synced",), ("hang",)]
        ]
        self.start("--zone")
        w = self.w
        self.assertTrue(
            wait_for(lambda: w.synced and w.slices.synced and w.namespaces.initial)
        )
        time.sleep(0.3)
        self.assertIsNone(self.names())
        self.assertFalse(os.path.exists(self.heartbeat_file))
        self.go.set()
        name = "kube-public.svc.cluster.local"
        self.assertTrue(wait_for(lambda: (self.names() or {}).get(name) == {}))
        self.assertTrue(wait_for(lambda: os.path.exists(self.heartbeat_file)))

    def test_heartbeat_waits_for_current_namespaces(self):
        expired = {"code": 410, "message": "expired"}
        self.api.namespace_watches = [
            [("initial",), ("synced",), ("wait", self.go), ("event", "ERROR", expired)],
            [("hang",)],
        ]
        self.start("--zone")
        self.assertTrue(wait_for(lambda: os.path.exists(self.heartbeat_file)))
        self.go.set()
        self.assertTrue(wait_for(lambda: len(self.api.namespace_requests) == 2))
        last_beat = os.stat(self.heartbeat_file).st_mtime_ns
        time.sleep(0.3)
        self.assertEqual(os.stat(self.heartbeat_file).st_mtime_ns, last_beat)

    def test_zone_without_namespace_access(self):
        self.api.add(svc("ns", "web"), ns("ns"), ns("kube-public"))
        self.api.namespace_watches = [[("status", 403)]]
        with self.assertLogs(sw.logger, "WARNING") as logs:
            self.start("--zone")
            self.assertTrue(wait_for(lambda: os.path.exists(self.heartbeat_file)))
            time.sleep(0.3)
        names, web = self.names(), "web.ns.svc.cluster.local"
        self.assertEqual(names[web], expected("web")[web])
        self.assertEqual(names["ns.svc.cluster.local"], {})
        self.assertNotIn("kube-public.svc.cluster.local", names)
        self.assertEqual(len(self.api.namespace_requests), 1)
        self.assertEqual(len(logs.output), 1)
        self.assertIn("only from Services", logs.output[0])

    def test_namespace_access_revoked(self):
        self.api.add(svc("ns", "web"), ns("ns"), ns("kube-public"))
        expired = {"code": 410, "message": "expired"}
        self.api.namespace_watches = [
            [("initial",), ("synced",), ("wait", self.go), ("event", "ERROR", expired)],
            [("status", 403)],
        ]
        name = "kube-public.svc.cluster.local"
        with self.assertLogs(sw.logger, "WARNING"):
            self.start("--zone")
            self.assertTrue(wait_for(lambda: name in (self.names() or {})))
            self.go.set()
            self.assertTrue(wait_for(lambda: name not in (self.names() or {})))
        self.assertEqual(self.names()["ns.svc.cluster.local"], {})


class SliceTest(unittest.TestCase):
    def names(self, *objects):
        w = sw.Watcher(parse_args("--cluster_domain=cluster.local", "--zone"))
        for o in objects:
            watcher = w.slices if "addressType" in o else w
            md = o["metadata"]
            watcher._set(
                watcher.state, (md["namespace"], md["name"]), watcher.render(o)
            )
        return w._names(0.0)

    def test_ready_endpoints_and_hostnames(self):
        v4 = [
            {"addresses": ["10.0.0.1"], "hostname": "db-0"},
            {
                "addresses": ["10.0.0.2"],
                "hostname": "db-1",
                "conditions": {"ready": False},
            },
            {"addresses": ["10.0.0.3"], "conditions": {"ready": True}},
        ]
        v6 = [{"addresses": ["FD00::1"], "hostname": "db-0"}]
        names = self.names(
            svc("ns", "db", ["None"]),
            eps("ns", "db", "db-v4", v4),
            eps("ns", "db", "db-v6", v6, family="IPv6"),
        )
        self.assertEqual(
            names["db.ns.svc.cluster.local"],
            {"A": ["10.0.0.1", "10.0.0.3"], "AAAA": ["fd00::1"], "ttl": 5},
        )
        self.assertEqual(
            names["db-0.db.ns.svc.cluster.local"],
            {"A": ["10.0.0.1"], "AAAA": ["fd00::1"], "ttl": 5},
        )
        self.assertNotIn("db-1.db.ns.svc.cluster.local", names)

    def test_skipped_slices_and_addresses(self):
        names = self.names(
            svc("ns", "db", ["None"]),
            eps("ns", "db", "fqdn", [{"addresses": ["db.example.com"]}], family="FQDN"),
            eps("ns", "db", "bad", [{"addresses": ["10.0.0.300", "fd00::1"]}]),
            eps("ns", "gone", "gone", [{"addresses": ["10.0.0.4"], "hostname": "g-0"}]),
        )
        self.assertEqual(names["db.ns.svc.cluster.local"], {"ttl": 5})
        self.assertNotIn("gone.ns.svc.cluster.local", names)
        self.assertNotIn("g-0.gone.ns.svc.cluster.local", names)

    def test_at_most_max_records(self):
        endpoints = [{"addresses": [f"10.0.1.{i}"]} for i in range(sw.MAX_RECORDS + 8)]
        names = self.names(svc("ns", "db", ["None"]), eps("ns", "db", "db", endpoints))
        self.assertEqual(len(names["db.ns.svc.cluster.local"]["A"]), sw.MAX_RECORDS)


class ZoneTest(unittest.TestCase):
    def watcher(self, *flags):
        return sw.Watcher(
            parse_args("--cluster_domain=cluster.local", "--zone", *flags)
        )

    def names(self, *objects, flags=()):
        w = self.watcher(*flags)
        for o in objects:
            watcher = w.namespaces if o.get("kind") == "Namespace" else w
            md = o["metadata"]
            watcher.state[(md.get("namespace"), md["name"])] = watcher.render(o)
        return w._names(0.0)

    def test_every_service_listed(self):
        w = self.watcher()
        for service in (
            svc("ns", "headless", ["None"]),
            svc("ns", "ext", None, "ExternalName"),
            svc("ns", "invalid", ["fd00::zz"]),
        ):
            name = service["metadata"]["name"]
            with self.subTest(name):
                self.assertEqual(
                    w.render(service)[1:3], (f"{name}.ns.svc.cluster.local", {"ttl": 5})
                )

    def test_zone_names(self):
        self.assertEqual(
            self.names(svc("a", "web"), svc("b", "db", ["None"])),
            {
                "svc.cluster.local": {"zone": True},
                "a.svc.cluster.local": {},
                "b.svc.cluster.local": {},
                "web.a.svc.cluster.local": {"A": ["10.96.0.10"], "ttl": 5},
                "db.b.svc.cluster.local": {"ttl": 5},
            },
        )

    def test_too_many_names_drop_the_zone(self):
        # The zone takes 5 names, but only Services with records fit.
        names = self.names(
            svc("a", "web"), svc("b", "db", ["None"]), flags=["--max_names=4"]
        )
        self.assertEqual(
            names, {"web.a.svc.cluster.local": {"A": ["10.96.0.10"], "ttl": 5}}
        )

    def test_max_names_counts_namespaces(self):
        # The zone svc.cluster.local, namespaces a and b, and web take 4 names.
        objects = [svc("a", "web"), ns("a"), ns("b")]
        names = self.names(*objects, flags=["--max_names=4"])
        self.assertEqual(names["b.svc.cluster.local"], {})
        names = self.names(*objects, flags=["--max_names=3"])
        self.assertEqual(
            names, {"web.a.svc.cluster.local": {"A": ["10.96.0.10"], "ttl": 5}}
        )

    def test_too_many_rrsets_drop_the_zone(self):
        web = svc("a", "web")
        web["spec"]["ports"] = [{"name": "http", "port": 80}]
        ext = svc("a", "ext", None, "ExternalName")
        ext["spec"]["externalName"] = "web.a.svc.cluster.local"
        out = svc("a", "out", None, "ExternalName")
        out["spec"]["externalName"] = "db.example.com"
        # One rrset for the SRV name, and two for the CNAME: for every type, and
        # for A with the target's address; none for the pass name
        names = self.names(web, ext, out, flags=["--max_rrsets=3"])
        self.assertEqual(names["svc.cluster.local"], {"zone": True})
        names = self.names(web, ext, out, flags=["--max_rrsets=2"])
        self.assertEqual(
            names, {"web.a.svc.cluster.local": {"A": ["10.96.0.10"], "ttl": 5}}
        )

    def test_external_name_targets(self):
        suffix = "ns.svc.cluster.local"
        cases = {
            # The loader adds web's address after the CNAME, and db has none.
            "to-web": (f"Web.{suffix}.", {"CNAME": f"web.{suffix}", "ttl": 5}),
            "to-db": (f"db.{suffix}", {"CNAME": f"db.{suffix}", "ttl": 5}),
            "to-out": ("db.example.com", {"pass": True}),
            "to-gone": (f"gone.{suffix}", {"pass": True}),
            "to-to-web": (f"to-web.{suffix}", {"pass": True}),
            "to-to-out": (f"to-out.{suffix}", {"pass": True}),
        }
        services = [svc("ns", "web"), svc("ns", "db", ["None"])]
        for name, (target, _) in cases.items():
            ext = svc("ns", name, None, "ExternalName")
            ext["spec"].update(externalName=target, ports=[{"name": "pg", "port": 1}])
            services.append(ext)
        names = self.names(*services)
        for name, (_, entry) in cases.items():
            with self.subTest(name):
                self.assertEqual(names[f"{name}.{suffix}"], entry)
        self.assertEqual([name for name in names if name.startswith("_")], [])

    def test_exclude_namespaces_refused(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertRaises(SystemExit, self.watcher, "--exclude_namespaces=a")
        self.assertIn("--exclude_namespaces", err.getvalue())


class ZoneRecordsTest(unittest.TestCase):
    def render(self, service):
        args = parse_args("--cluster_domain=cluster.local", "--zone")
        return sw.Watcher(args).render(service)[1:]

    def test_srv_of_named_ports(self):
        web = svc("ns", "web")
        web["spec"]["ports"] = [
            {"name": "http", "port": 80, "protocol": "TCP"},
            {"name": "dns", "port": 53, "protocol": "UDP"},
            {"port": 8080},
        ]
        fqdn = "web.ns.svc.cluster.local"

        def srv(port):
            record = {"priority": 0, "weight": 100, "port": port, "target": fqdn}
            return {"ttl": 5, "SRV": [record]}

        self.assertEqual(
            self.render(web),
            (
                fqdn,
                {"A": ["10.96.0.10"], "ttl": 5},
                {f"_http._tcp.{fqdn}": srv(80), f"_dns._udp.{fqdn}": srv(53)},
            ),
        )

    def test_external_name_cname(self):
        ext = svc("ns", "ext", None, "ExternalName")
        ext["spec"].update(externalName="DB.Example.com.", ports=[{"name": "x"}])
        self.assertEqual(
            self.render(ext),
            ("ext.ns.svc.cluster.local", {"CNAME": "db.example.com", "ttl": 5}, {}),
        )

    def test_srv_names_only_in_zone(self):
        web = svc("ns", "web")
        web["spec"]["ports"] = [{"name": "http", "port": 80}]
        w = sw.Watcher(parse_args("--cluster_domain=cluster.local", "--zone"))
        w.state[("ns", "web")] = w.render(web)
        self.assertIn("_http._tcp.web.ns.svc.cluster.local", w._names(0.0))
        w = sw.Watcher(parse_args("--cluster_domain=cluster.local"))
        w.state[("ns", "web")] = w.render(web)
        self.assertEqual(w._names(0.0), expected("web"))


class HeadlessSrvTest(unittest.TestCase):
    def names(self, endpoints, domain="cluster.local", family="IPv4"):
        w = sw.Watcher(parse_args(f"--cluster_domain={domain}", "--zone"))
        db = eps("ns", "db", "db", endpoints, family)
        db["ports"] = [{"name": "pg", "port": 5432}]
        w._set(w.state, ("ns", "db"), w.render(svc("ns", "db", ["None"])))
        w.slices._set(w.slices.state, ("ns", "db"), w.slices.render(db))
        return w._names(0.0)

    def test_srv_points_to_endpoint_names(self):
        v4 = eps(
            "ns",
            "db",
            "db-v4",
            [
                {"addresses": ["10.0.0.2"], "hostname": "db-0"},
                {"addresses": ["10.0.0.3"]},
                {"addresses": ["10.0.0.4"], "conditions": {"ready": False}},
            ],
        )
        v6 = eps("ns", "db", "db-v6", [{"addresses": ["fd00::2"], "hostname": "db-0"}])
        v6["addressType"] = "IPv6"
        for eps_ in (v4, v6):
            eps_["ports"] = [
                {"name": "pg", "port": 5432, "protocol": "TCP"},
                {"port": 9},
            ]
        w = sw.Watcher(parse_args("--cluster_domain=cluster.local", "--zone"))
        w._set(w.state, ("ns", "db"), w.render(svc("ns", "db", ["None"])))
        for eps_ in (v4, v6):
            key = ("ns", eps_["metadata"]["name"])
            w.slices._set(w.slices.state, key, w.slices.render(eps_))
        names = w._names(0.0)
        fqdn = "db.ns.svc.cluster.local"
        self.assertEqual(names[f"10-0-0-3.{fqdn}"], {"A": ["10.0.0.3"], "ttl": 5})
        self.assertNotIn(f"10-0-0-4.{fqdn}", names)
        # One record per endpoint name, though db-0 has both families
        srv = [
            {"priority": 0, "weight": 50, "port": 5432, "target": f"{host}.{fqdn}"}
            for host in ("10-0-0-3", "db-0")
        ]
        self.assertEqual(names[f"_pg._tcp.{fqdn}"], {"ttl": 5, "SRV": srv})
        self.assertEqual(
            [name for name in names if name.startswith("_")], [f"_pg._tcp.{fqdn}"]
        )

    def test_dashed_ipv6_names(self):
        endpoints = [{"addresses": ["fd00:10:244:2::"]}, {"addresses": ["fd00::1c"]}]
        names = self.names(endpoints, family="IPv6")
        fqdn = "db.ns.svc.cluster.local"
        # A label cannot end with a dash, so CoreDNS appends a 0.
        hosts = [f"fd00--1c.{fqdn}", f"fd00-10-244-2--0.{fqdn}"]
        self.assertEqual(names[hosts[1]], {"AAAA": ["fd00:10:244:2::"], "ttl": 5})
        srv = [
            {"priority": 0, "weight": 50, "port": 5432, "target": host}
            for host in hosts
        ]
        self.assertEqual(names[f"_pg._tcp.{fqdn}"], {"ttl": 5, "SRV": srv})

    def test_srv_capped_by_size(self):
        hosts = [f"db-replica-{i:02}" for i in range(32)]
        endpoints = [
            {"addresses": [f"10.0.0.{i + 1}"], "hostname": host}
            for i, host in enumerate(hosts)
        ]
        with self.assertLogs(sw.logger, "WARNING") as logs:
            names = self.names(endpoints)
        fqdn = "db.ns.svc.cluster.local"
        # Each record takes 18 bytes plus 39 for its target in wire format: 17
        # records fit in 1024 bytes, and 18 do not.
        srv = [
            {"priority": 0, "weight": 5, "port": 5432, "target": f"{host}.{fqdn}"}
            for host in hosts[:17]
        ]
        self.assertEqual(names[f"_pg._tcp.{fqdn}"], {"ttl": 5, "SRV": srv})
        self.assertIn("keeping 17 of 32 SRV records", logs.output[0])

    def test_srv_skips_invalid_targets(self):
        # The SRV name, _pg._tcp.db.ns.svc.<domain>, has 253 bytes; the target
        # of db-0 has 249, and that of db-replica-0 257.
        domain = ".".join(["x" * 63] * 3 + ["x" * 42])
        endpoints = [
            {"addresses": ["10.0.0.1"], "hostname": "db-0"},
            {"addresses": ["10.0.0.2"], "hostname": "db-replica-0"},
        ]
        with self.assertLogs(sw.logger, "WARNING") as logs:
            names = self.names(endpoints, domain)
        fqdn = f"db.ns.svc.{domain}"
        srv = [{"priority": 0, "weight": 100, "port": 5432, "target": f"db-0.{fqdn}"}]
        self.assertEqual(names[f"_pg._tcp.{fqdn}"], {"ttl": 5, "SRV": srv})
        self.assertIn(f"skipping SRV target db-replica-0.{fqdn}", logs.output[0])
