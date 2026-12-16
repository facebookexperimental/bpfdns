#!/usr/bin/env python3
# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This software may be used and distributed according to the terms of the
# GNU General Public License version 2.

"""Writes the bpfdns names file from the Services of a Kubernetes cluster."""

import argparse
import contextlib
import http.client
import ipaddress
import json
import logging
import os
import pathlib
import queue
import random
import signal
import socket
import ssl
import threading
import time
import urllib.parse

SA_DIR = "/var/run/secrets/kubernetes.io/serviceaccount"
FIELD_SELECTOR = "spec.clusterIP!=None,spec.type!=ExternalName"
INITIAL_EVENTS_END = "k8s.io/initial-events-end"
MAX_RECORDS = 32  # addresses per family, as in dns.shared.h

logger: logging.Logger = logging.getLogger(__name__)


class ApiError(Exception):
    def __init__(self, status, message, retry_after=None):
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.retry_after = int(retry_after) if str(retry_after).isdigit() else 0


class Expired(ApiError):
    """The resourceVersion or continue token is too old: list again."""


class NoStreamingList(Exception):
    """The API server did not stream the initial list."""


def valid_name(name):
    labels = name.encode().split(b".")
    # dns_loader takes names of at most 255 bytes in wire format.
    return all(0 < len(label) < 64 for label in labels) and len(name.encode()) <= 253


def cluster_domain(resolv_conf):
    """<domain> of kubelet's '<ns>.svc.<domain> svc.<domain> <domain>' search list."""
    with contextlib.suppress(OSError), open(resolv_conf) as f:
        search = [line.split()[1:] for line in f if line.split()[:1] == ["search"]]
        s = [word.rstrip(".").lower() for word in (search or [[]])[-1]]
        for ns_svc, svc, domain in zip(s, s[1:], s[2:]):
            if svc == "svc." + domain and ns_svc.endswith("." + svc):
                return domain
    return None


def write_atomic(path, data):
    tmp = os.path.join(os.path.dirname(path), f".{os.path.basename(path)}.tmp")
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def read_lines(resp, lines):
    try:
        for line in resp:
            lines.put(line)
        lines.put(None)
    except Exception as e:  # raised again by the watch loop
        lines.put(e)


class Watcher:
    page_size = 500
    debounce = 0.5
    max_delay = 2.0
    beat_interval = 5.0
    read_timeout = 150.0
    watch_timeout = (240, 360)
    initial_timeout = 60.0
    backoff_cap = 30.0
    tick = 0.1

    def __init__(self, args):
        self.args = args
        self.exclude = set(filter(None, args.exclude_namespaces.split(",")))
        self.state = {}  # (namespace, name) -> (creationTimestamp, fqdn, entry)
        self.initial = None  # the state a streaming list is building
        self.rv = None
        self.failures = 0
        self.streaming = True
        self.early_ends = 0  # streaming lists in a row that ended before the bookmark
        self.written = None
        self.pending = None  # time of the first change not written yet
        self.last_change = self.last_heard = 0.0
        self.last_beat = self.cap_logged = float("-inf")
        self.stop = threading.Event()

    def render(self, svc):
        """(creationTimestamp, fqdn, entry) of a Service bpfdns answers, or None."""
        md, spec = svc.get("metadata") or {}, svc.get("spec") or {}
        ns, name = md.get("namespace"), md.get("name")
        if not ns or not name or ns in self.exclude:
            return None
        fqdn = f"{name}.{ns}.svc.{self.args.cluster_domain}".lower()
        if not valid_name(fqdn):
            logger.warning("skipping %s: bad name", fqdn)
            return None
        records = self.records(ns, name, spec)
        # A zone lists every Service, so that none gets NXDOMAIN; those without
        # records get empty answers.
        if records is None and not self.args.zone:
            return None
        entry = {"ttl": self.args.ttl, **(records or {})}
        return md.get("creationTimestamp") or "", fqdn, entry

    def records(self, ns, name, spec):
        """The A and AAAA records of a Service's cluster IPs, or None."""
        if spec.get("type") == "ExternalName":
            return None
        ips = spec.get("clusterIPs") or [spec.get("clusterIP")]
        try:
            addrs = [ipaddress.ip_address(ip) for ip in ips if ip and ip != "None"]
            if any(getattr(addr, "scope_id", None) for addr in addrs):
                raise ValueError("dns_loader rejects scoped addresses")
        except ValueError:
            logger.warning("skipping %s/%s: invalid cluster IPs %s", ns, name, ips)
            return None
        records = {}
        for addr in addrs:
            family = "A" if addr.version == 4 else "AAAA"
            records.setdefault(family, []).append(str(addr))
        if records and max(map(len, records.values())) > MAX_RECORDS:
            logger.warning("skipping %s/%s: too many addresses", ns, name)
            return None
        return records or None

    def run(self):
        while not self.stop.is_set():
            delay = 0.0
            try:
                if self.rv is None and not self.streaming:
                    self._list()
                self._watch()
                self.failures = 0
            except NoStreamingList as e:
                logger.warning("%s; using paginated lists", e)
                self.streaming = False
            except (ApiError, OSError, ValueError, http.client.HTTPException) as e:
                if isinstance(e, Expired):
                    self.rv = None
                self.failures = min(self.failures + 1, 10)
                delay = min(self.backoff_cap, 2**self.failures / 4)
                delay *= random.uniform(0.5, 1)
                delay = max(delay, getattr(e, "retry_after", 0))
                logger.warning("%s; retrying in %.1f s", e, delay)
            self._sleep(delay)

    def _sleep(self, delay):
        deadline = time.monotonic() + delay
        while not self.stop.is_set() and time.monotonic() < deadline:
            self._tick()
            self.stop.wait(self.tick)

    def _get(self, params):
        """Connection and response of a successful GET /api/v1/services."""
        url = urllib.parse.urlsplit(self.args.apiserver)
        if url.scheme == "https":
            # Read the CA bundle and the token for every connection: both rotate.
            ctx = ssl.create_default_context(cafile=self.args.ca_file)
            conn = http.client.HTTPSConnection(url.hostname, url.port, context=ctx)
        else:
            conn = http.client.HTTPConnection(url.hostname, url.port)
        conn.timeout = self.read_timeout
        headers = {"Accept": "application/json"}
        with contextlib.ExitStack() as cleanup:
            cleanup.callback(conn.close)
            if self.args.token_file:
                with open(self.args.token_file) as f:
                    headers["Authorization"] = "Bearer " + f.read().strip()
            query = urllib.parse.urlencode(params)
            conn.request("GET", f"/api/v1/services?{query}", headers=headers)
            resp = conn.getresponse()
            if resp.status == 200:
                cleanup.pop_all()
                return conn, resp
            body = resp.read(65536)
        try:
            message = json.loads(body).get("message", "")
        except (ValueError, AttributeError):
            message = body[:200].decode(errors="replace")
        error = Expired if resp.status == 410 else ApiError
        raise error(resp.status, message, resp.getheader("Retry-After"))

    def _list(self):
        state, params = {}, {"limit": self.page_size}
        while True:
            conn, resp = self._get(params)
            try:
                page = json.load(resp)
            finally:
                conn.close()
            for svc in page.get("items") or []:
                md = svc.get("metadata") or {}
                key = (md.get("namespace"), md.get("name"))
                self._set(state, key, self.render(svc))
            meta = page.get("metadata") or {}
            if not meta.get("continue"):
                return self._synced(state, meta.get("resourceVersion"))
            params["continue"] = meta["continue"]

    def _watch(self):
        params = {"watch": 1, "allowWatchBookmarks": "true"}
        params["timeoutSeconds"] = random.randint(*self.watch_timeout)
        # A zone needs headless and ExternalName Services too.
        if self.streaming and not self.args.zone:
            params["fieldSelector"] = FIELD_SELECTOR
        if self.rv is None:
            params.update(sendInitialEvents="true", resourceVersionMatch="NotOlderThan")
        else:
            params["resourceVersion"] = self.rv
        self.initial = {} if self.rv is None else None
        try:
            self._stream(params)
        except ApiError as e:
            # 400: no field selector on spec.clusterIP; 422: no streaming lists
            if self.initial is None or e.status not in (400, 422):
                raise
            raise NoStreamingList(f"streaming list rejected ({e})") from e

    def _stream(self, params):
        conn, resp = self._get(params)
        start, events = time.monotonic(), 0
        try:
            for line in self._lines(resp):
                deadline = start + self.initial_timeout
                if self.initial is not None and time.monotonic() > deadline:
                    raise self._ended_early("no initial-events-end bookmark")
                if line.strip():
                    events += 1
                    self._handle(json.loads(line))
        finally:
            if conn.sock:  # wakes up read_lines
                with contextlib.suppress(OSError):
                    conn.sock.shutdown(socket.SHUT_RDWR)
            conn.close()
        if self.stop.is_set():
            return
        if self.initial is not None:
            raise self._ended_early("the watch ended before the initial events")
        if not events and time.monotonic() - start < 1:
            raise ApiError(200, "watch closed within a second without events")

    def _ended_early(self, reason):
        """A restarting API server ends one streaming list early, one that ignores
        sendInitialEvents all of them."""
        self.early_ends += 1
        return NoStreamingList(reason) if self.early_ends > 1 else ApiError(200, reason)

    def _lines(self, resp):
        """Lines of resp, and an empty line after every idle tick."""
        lines = queue.Queue()
        threading.Thread(target=read_lines, args=(resp, lines), daemon=True).start()
        while not self.stop.is_set():
            self._tick()
            try:
                line = lines.get(timeout=self.tick)
            except queue.Empty:
                line = b""
            if isinstance(line, Exception):
                raise line
            if line is None:
                return
            yield line

    def _handle(self, event):
        kind, obj = event.get("type"), event.get("object") or {}
        md = obj.get("metadata") or {}
        if kind == "ERROR":
            error = Expired if obj.get("code") == 410 else ApiError
            raise error(obj.get("code"), obj.get("message"))
        if kind in ("ADDED", "MODIFIED", "DELETED"):
            state = self.state if self.initial is None else self.initial
            value = None if kind == "DELETED" else self.render(obj)
            self._set(state, (md.get("namespace"), md.get("name")), value)
        elif kind == "BOOKMARK" and self.initial is not None:
            if (md.get("annotations") or {}).get(INITIAL_EVENTS_END) == "true":
                self._synced(self.initial, md.get("resourceVersion"))
                self.initial, self.early_ends = None, 0
        if self.initial is None:
            self.rv = md.get("resourceVersion") or self.rv
            self.last_heard = time.monotonic()

    def _set(self, state, key, value):
        if state.get(key) == value:
            return
        if value is None:
            del state[key]
        else:
            state[key] = value
        if state is self.state:
            self._changed()

    def _changed(self):
        self.last_change = time.monotonic()
        if self.pending is None:
            self.pending = self.last_change

    def _synced(self, state, rv):
        self.state, self.rv = state, rv
        self.last_heard = time.monotonic()
        self._changed()

    def _tick(self):
        now = time.monotonic()
        try:
            if self.pending is not None and now >= min(
                self.last_change + self.debounce, self.pending + self.max_delay
            ):
                self._flush(now)
            if (
                self.args.heartbeat_file
                and self.rv is not None
                and self.pending is None
                and now - self.last_heard < self.args.max_stale_s
                and now - self.last_beat >= self.beat_interval
            ):
                pathlib.Path(self.args.heartbeat_file).touch()
                self.last_beat = now
        except OSError as e:
            raise SystemExit(f"service_watcher: {e}") from e

    def _flush(self, now):
        names = self._names(now)
        data = json.dumps(names, sort_keys=True).encode()
        if data != self.written:
            write_atomic(self.args.json_file_path, data)
            self.written = data
            logger.info("wrote %d names", len(names))
        self.pending = None

    def _names(self, now):
        """The oldest Services that fit, and in a zone the zone's own names."""
        services = sorted(self.state.values(), key=lambda value: value[:2])
        if self.args.zone:
            domain = self.args.cluster_domain
            names = {fqdn: entry for _, fqdn, entry in services}
            # <ns>.svc.<domain> and the zone, svc.<domain>, get empty answers.
            names.update({fqdn.split(".", 1)[1]: {} for fqdn in list(names)})
            names.update({f"svc.{domain}": {"zone": True}})
            if len(names) <= self.args.max_names:
                return names
            self._log_cap(now, "too many names for a zone; leaving misses to DNS")
            # Without a zone, names without records go to cluster DNS too.
            services = [s for s in services if {"A", "AAAA"} & set(s[2])]
        dropped = len(services) - self.args.max_names
        if dropped > 0:
            self._log_cap(now, f"leaving the {dropped} newest Services to cluster DNS")
        return {fqdn: entry for _, fqdn, entry in services[: self.args.max_names]}

    def _log_cap(self, now, message):
        if now - self.cap_logged >= 60:
            logger.warning(message)
            self.cap_logged = now


def parse_args(argv=None):
    host = os.environ.get("KUBERNETES_SERVICE_HOST", "")
    port = os.environ.get("KUBERNETES_SERVICE_PORT", "443")
    url = f"https://[{host}]:{port}" if ":" in host else f"https://{host}:{port}"
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--apiserver", default=url if host else "", help="API server URL")
    p.add_argument("--token_file", default=f"{SA_DIR}/token", help="empty: none")
    p.add_argument("--ca_file", default=f"{SA_DIR}/ca.crt")
    p.add_argument("--json_file_path", default="/run/bpfdns/names.json")
    p.add_argument("--heartbeat_file", default="", help="touched while current")
    p.add_argument("--max_stale_s", type=float, default=120, help="API silence limit")
    p.add_argument("--cluster_domain", default="auto", help="auto: from search")
    p.add_argument("--resolv_conf", default="/etc/resolv.conf")
    p.add_argument("--ttl", type=int, default=5)
    p.add_argument("--max_names", type=int, default=10000, help="oldest kept")
    p.add_argument("--exclude_namespaces", default="", help="comma-separated")
    p.add_argument(
        "--zone",
        action="store_true",
        help="answer svc.<cluster domain>: NXDOMAIN for unlisted names in it",
    )
    args = p.parse_args(argv)
    if args.zone and args.exclude_namespaces:
        p.error("--zone answers every namespace, so it excludes --exclude_namespaces")
    if args.cluster_domain == "auto":
        args.cluster_domain = cluster_domain(args.resolv_conf) or ""
        if not args.cluster_domain:
            p.error(f"no cluster domain in {args.resolv_conf}; set --cluster_domain")
    args.cluster_domain = args.cluster_domain.rstrip(".").lower()
    if not valid_name(f"x.x.svc.{args.cluster_domain}"):
        p.error(f"invalid --cluster_domain {args.cluster_domain!r}")
    if not args.apiserver:
        p.error("set --apiserver or KUBERNETES_SERVICE_HOST")
    # dns_loader rejects files with more names than dns_map holds (10000).
    if not (0 <= args.ttl < 2**31 and 0 <= args.max_names <= 10000):
        p.error("--ttl must be in [0, 2147483647] and --max_names in [0, 10000]")
    return args


def main(argv=None):
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    logger.info("watching %s for %s", args.apiserver, args.cluster_domain)
    # PID 1 ignores SIGTERM without a handler. Writes are atomic: exit at once.
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    Watcher(args).run()


if __name__ == "__main__":
    main()
