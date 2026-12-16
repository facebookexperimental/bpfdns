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
import re
import signal
import socket
import ssl
import threading
import time
import urllib.parse

SA_DIR = "/var/run/secrets/kubernetes.io/serviceaccount"
FIELD_SELECTOR = "spec.clusterIP!=None,spec.type!=ExternalName"
INITIAL_EVENTS_END = "k8s.io/initial-events-end"
HEADLESS_LABEL = "service.kubernetes.io/headless"
MAX_RECORDS = 32  # addresses per family, as in dns.shared.h
MAX_RRSET_RRS = 32  # SRV records per name, as in dns.shared.h
MAX_RRSET_LEN = 1024  # bytes of a name's SRV records, as in dns.shared.h
MAX_RRSETS = 4096  # SRV and CNAME rrsets, as in dns.shared.h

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


class Forbidden(Exception):
    """The API server refused the request for lack of permission."""


def valid_name(name):
    labels = name.encode().split(b".")
    # dns_loader takes names of at most 255 bytes in wire format.
    return all(0 < len(label) < 64 for label in labels) and len(name.encode()) <= 253


def valid_address(address, family):
    """address in canonical form if it is an unscoped address of family."""
    with contextlib.suppress(ValueError):
        addr = ipaddress.ip_address(address)
        if addr.version == (4 if family == "A" else 6) and not getattr(
            addr, "scope_id", None
        ):
            return str(addr)
    return None


def srv_records(owner, targets):
    """The SRV records of owner, equally weighted, to the (target, port) pairs
    with valid targets, up to the first that dns_loader would drop."""
    fit, size = [], 0
    for target, port in targets:
        if not valid_name(target):
            logger.warning("skipping SRV target %s of %s: bad name", target, owner)
            continue
        # dns_loader writes a 12-byte header, 6 bytes of priority, weight and
        # port, and the uncompressed target, 2 bytes longer than its name.
        size += 20 + len(target.encode())
        if len(fit) == MAX_RRSET_RRS or size > MAX_RRSET_LEN:
            logger.warning(
                "keeping %d of %d SRV records of %s: no room for more",
                len(fit),
                len(targets),
                owner,
            )
            break
        fit.append((target, port))
    return [
        {"priority": 0, "weight": max(1, 100 // len(fit)), "port": p, "target": t}
        for t, p in fit
    ]


def rrset_count(names):
    """The number of rrsets dns_loader writes for names: one per SRV name, and
    per CNAME one for every type plus one per address family of a listed target."""
    count = 0
    for entry in names.values():
        count += "SRV" in entry
        if "CNAME" in entry:
            target = names.get(entry["CNAME"], {})
            count += 1 + bool(target.get("A")) + bool(target.get("AAAA"))
    return count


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
    """Watches the Services and writes the names file."""

    path = "/api/v1/services"
    page_size = 500
    debounce = 0.5
    max_delay = 2.0
    beat_interval = 5.0
    read_timeout = 150.0
    watch_timeout = (240, 360)
    initial_timeout = 60.0
    backoff_cap = 30.0
    tick = 0.1

    def __init__(self, args, parent=None):
        self.args = args
        self.exclude = set(filter(None, args.exclude_namespaces.split(",")))
        self.state = {}  # (namespace, name) -> render(object)
        self.initial = None  # the state a streaming list is building
        self.rv = None
        self.synced = False  # whether a list has completed
        self.failures = 0
        self.streaming = True
        self.early_ends = 0  # streaming lists in a row that ended before the bookmark
        self.written = None
        self.pending = None  # time of the first change not written yet
        self.last_change = self.last_heard = 0.0
        self.last_beat = self.cap_logged = float("-inf")
        self.parent = parent or self
        self.lock = parent.lock if parent else threading.Lock()
        self.stop = parent.stop if parent else threading.Event()
        # A zone answers for headless Services from their EndpointSlices, and
        # for every namespace.
        zone = args.zone and not parent
        self.slices = SliceWatcher(args, self) if zone else None
        self.namespaces = NamespaceWatcher(args, self) if zone else None

    def render(self, svc):
        """(creationTimestamp, fqdn, entry, srv) of a Service bpfdns answers, or
        None; srv holds the SRV records of its named ports, by name."""
        md, spec = svc.get("metadata") or {}, svc.get("spec") or {}
        ns, name = md.get("namespace"), md.get("name")
        if not ns or not name or ns in self.exclude:
            return None
        fqdn = f"{name}.{ns}.svc.{self.args.cluster_domain}".lower()
        if not valid_name(fqdn):
            logger.warning("skipping %s: bad name", fqdn)
            return None
        records = self.records(ns, name, spec)
        if self.args.zone and spec.get("type") == "ExternalName":
            target = str(spec.get("externalName") or "").rstrip(".").lower()
            records = {"CNAME": target} if valid_name(target) else None
        # A zone lists every Service, so that none gets NXDOMAIN; those without
        # records get empty answers.
        if records is None and not self.args.zone:
            return None
        entry = {"ttl": self.args.ttl, **(records or {})}
        srv = self.srv(fqdn, spec) if records and "CNAME" not in records else {}
        return md.get("creationTimestamp") or "", fqdn, entry, srv

    def srv(self, fqdn, spec):
        """In a zone, the SRV records of the named ports of a Service with
        cluster IPs, by name."""
        srv = {}
        for port in spec.get("ports") or [] if self.args.zone else []:
            proto = str(port.get("protocol") or "TCP").lower()
            owner = f"_{port.get('name')}._{proto}.{fqdn}".lower()
            if port.get("name") and isinstance(port.get("port"), int):
                srv.setdefault(owner, []).append((fqdn, port["port"]))
        return {
            owner: {"ttl": self.args.ttl, "SRV": srv_records(owner, targets)}
            for owner, targets in srv.items()
            if valid_name(owner)
        }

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

    def selector(self, listing):
        """Narrows a list or watch to the objects that the names come from."""
        if listing or self.args.zone or not self.streaming:
            return {}
        return {"fieldSelector": FIELD_SELECTOR}

    def run(self):
        for watcher in filter(None, (self.slices, self.namespaces)):
            threading.Thread(target=watcher.run, daemon=True).start()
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
        """Connection and response of a successful GET of path."""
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
            conn.request("GET", f"{self.path}?{query}", headers=headers)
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
        state, params = {}, {"limit": self.page_size, **self.selector(True)}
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
        params.update(self.selector(False))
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
        with self.lock:
            if state.get(key) == value:
                return
            if value is None:
                del state[key]
            else:
                state[key] = value
            if state is self.state:
                self._changed()

    def _changed(self):
        parent = self.parent
        parent.last_change = time.monotonic()
        if parent.pending is None:
            parent.pending = parent.last_change

    def _synced(self, state, rv):
        with self.lock:
            self.state, self.rv, self.synced = state, rv, True
            self.last_heard = time.monotonic()
            self._changed()

    def _tick(self):
        if self.parent is not self:
            return self.parent._tick()
        now = time.monotonic()
        try:
            with self.lock:
                # Every watch's first list completes before anything is written.
                if (
                    self.pending is not None
                    and all(w.synced for w in (self, self.slices, self.namespaces) if w)
                    and now
                    >= min(
                        self.last_change + self.debounce, self.pending + self.max_delay
                    )
                ):
                    self._flush(now)
                if (
                    self.args.heartbeat_file
                    and self.pending is None
                    and self._current(now)
                    and now - self.last_beat >= self.beat_interval
                ):
                    pathlib.Path(self.args.heartbeat_file).touch()
                    self.last_beat = now
        except OSError as e:
            raise SystemExit(f"service_watcher: {e}") from e

    def _current(self, now):
        """Whether every watch has synced and heard from the API server lately."""
        return all(
            w.rv is not None and now - w.last_heard < self.args.max_stale_s
            for w in (self, self.slices, self.namespaces)
            if w
        )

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
            # Every namespace and the zone, svc.<domain>, get empty answers; a
            # Service can arrive before its namespace.
            names = {fqdn.split(".", 1)[1]: {} for _, fqdn, *_ in services}
            if self.namespaces:
                names.update({name: {} for name in self.namespaces.state.values()})
            names.update({f"svc.{domain}": {"zone": True}})
            listed = {fqdn: entry for _, fqdn, entry, _ in services}
            names.update(listed)
            for *_, srv in services:
                names.update(srv)
            # A slice can briefly outlive its Service.
            names.update(self.slices.names(listed))
            # Stub resolvers do not follow a CNAME, so cluster DNS answers for
            # those whose target the loader cannot follow with its records.
            for name, entry in names.items():
                target = names.get(entry["CNAME"]) if "CNAME" in entry else {}
                if target is None or {"CNAME", "pass"} & set(target):
                    names[name] = {"pass": True}
            if (
                len(names) <= self.args.max_names
                and rrset_count(names) <= self.args.max_rrsets
            ):
                return names
            self._log_cap(
                now, "too many names or rrsets for a zone; leaving misses to DNS"
            )
            # Without a zone, names without records go to cluster DNS too.
            services = [s for s in services if {"A", "AAAA"} & set(s[2])]
        dropped = len(services) - self.args.max_names
        if dropped > 0:
            self._log_cap(now, f"leaving the {dropped} newest Services to cluster DNS")
        return {fqdn: entry for _, fqdn, entry, _ in services[: self.args.max_names]}

    def _log_cap(self, now, message):
        if now - self.cap_logged >= 60:
            logger.warning(message)
            self.cap_logged = now


class SliceWatcher(Watcher):
    """Watches the EndpointSlices of headless Services for their addresses."""

    path = "/apis/discovery.k8s.io/v1/endpointslices"

    def selector(self, listing):
        return {"labelSelector": HEADLESS_LABEL}

    def render(self, eps):
        """(namespace, Service, family, endpoints, ports) of an EndpointSlice:
        the (hostname, addresses) of its ready endpoints and the (name,
        protocol, port) of its named ports; or None."""
        md = eps.get("metadata") or {}
        ns = md.get("namespace")
        svc = (md.get("labels") or {}).get("kubernetes.io/service-name")
        family = {"IPv4": "A", "IPv6": "AAAA"}.get(eps.get("addressType"))
        if not ns or not svc or not family:
            return None
        # The EndpointSlice controller marks every endpoint ready when the
        # Service publishes not-ready addresses, and no condition means ready.
        endpoints = tuple(
            (ep.get("hostname"), tuple(ep.get("addresses") or ()))
            for ep in eps.get("endpoints") or ()
            if (ep.get("conditions") or {}).get("ready") is not False
        )
        ports = tuple(
            (port["name"], str(port.get("protocol") or "TCP").lower(), port["port"])
            for port in eps.get("ports") or ()
            if port.get("name") and isinstance(port.get("port"), int)
        )
        return ns, svc, family, endpoints, ports

    def names(self, listed):
        """The names of listed headless Services: theirs, with their ready
        endpoints' addresses; one per endpoint, named after its hostname or,
        as CoreDNS names it, its address with dashes and a 0 after a final
        dash; and SRV names of their named ports, pointing to the endpoints'
        names."""
        found, srv = {}, {}
        for ns, svc, family, endpoints, ports in self.state.values():
            fqdn = f"{svc}.{ns}.svc.{self.args.cluster_domain}".lower()
            if fqdn not in listed:
                continue
            for hostname, addresses in endpoints:
                valid = sorted(
                    filter(None, (valid_address(a, family) for a in addresses))
                )
                dashed = re.sub("[.:]", "-", valid[0]) if valid else ""
                label = hostname or re.sub("-$", "-0", dashed)
                host = f"{label}.{fqdn}".lower()
                for name in [fqdn] + [host] * bool(label):
                    found.setdefault(name, {}).setdefault(family, set()).update(valid)
                for name, proto, port in ports if label else ():
                    srv.setdefault(f"_{name}._{proto}.{fqdn}", set()).add((host, port))
        names = {
            name: {
                "ttl": self.args.ttl,
                **{f: sorted(a)[:MAX_RECORDS] for f, a in records.items() if a},
            }
            for name, records in found.items()
        }
        for owner, targets in srv.items():
            records = srv_records(owner, sorted(targets))
            if records:
                names[owner] = {"ttl": self.args.ttl, "SRV": records}
        return {name: entry for name, entry in names.items() if valid_name(name)}


class NamespaceWatcher(Watcher):
    """Watches the namespaces, whose names get empty answers."""

    path = "/api/v1/namespaces"

    def selector(self, listing):
        return {}

    def render(self, ns):
        """<namespace>.svc.<domain> of a namespace, or None."""
        name = (ns.get("metadata") or {}).get("name")
        fqdn = f"{name}.svc.{self.args.cluster_domain}".lower()
        return fqdn if name and valid_name(fqdn) else None

    def run(self):
        try:
            super().run()
        except Forbidden as e:
            logger.warning(
                "%s; namespace names come only from Services until the watcher "
                "restarts with a ClusterRole that allows listing and watching "
                "namespaces",
                e,
            )
            with self.lock:
                self.parent.namespaces = None
                self._changed()

    def _get(self, params):
        try:
            return super()._get(params)
        except ApiError as e:
            if e.status == 403:
                raise Forbidden(e) from e
            raise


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
    p.add_argument("--max_rrsets", type=int, default=MAX_RRSETS, help="in a zone")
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
    # dns_loader rejects files with more names than dns_map holds (10000), or
    # more rrsets than dns_rrsets holds.
    if not (0 <= args.ttl < 2**31 and 0 <= args.max_names <= 10000):
        p.error("--ttl must be in [0, 2147483647] and --max_names in [0, 10000]")
    if not 0 <= args.max_rrsets <= MAX_RRSETS:
        p.error(f"--max_rrsets must be in [0, {MAX_RRSETS}]")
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
