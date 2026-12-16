# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This software may be used and distributed according to the terms of the
# GNU General Public License version 2.

"""A plain-HTTP kube-apiserver stand-in for Services, EndpointSlices and Namespaces."""

import json
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def svc(ns, name, ips=("10.96.0.10",), kind="ClusterIP", rv="1", ctime="2026-01-01"):
    spec = {"type": kind}
    if ips:
        spec.update(clusterIP=ips[0], clusterIPs=list(ips))
    md = {"namespace": ns, "name": name, "resourceVersion": rv}
    return {"metadata": dict(md, creationTimestamp=ctime), "spec": spec}


def eps(ns, svc_name, name, endpoints, family="IPv4", rv="1"):
    labels = {"kubernetes.io/service-name": svc_name}
    md = {"namespace": ns, "name": name, "resourceVersion": rv, "labels": labels}
    return {"metadata": md, "addressType": family, "endpoints": endpoints}


def ns(name, rv="1"):
    return {"kind": "Namespace", "metadata": {"name": name, "resourceVersion": rv}}


def bookmark(rv, initial_events_end=False):
    md = {"resourceVersion": rv}
    if initial_events_end:
        md["annotations"] = {"k8s.io/initial-events-end": "true"}
    return ("event", "BOOKMARK", {"kind": "Service", "metadata": md})


class FakeApi:
    """Serves `services`, `slices` and `namespaces` to the watcher; the last two
    have their own `slice_watches`, `slice_requests`, `namespace_watches` and
    `namespace_requests`.

    Lists page through `services`, or return the scripted `lists` responses.
    Every watch runs the next script in `watches`, a list of these actions:
    ("initial",) sends ADDED for every Service, ("synced",) the bookmark that
    ends the initial events, ("event", type, object) any event, ("sleep", s),
    ("wait", event) blocks until the event is set, ("hang",) until close(), and
    ("status", code[, retry_after]) answers with an error. Without a script, a
    watch hangs, after the initial events of a streaming list.
    """

    def __init__(self):
        self.services = {}
        self.slices = {}
        self.slice_watches = []
        self.slice_requests = []
        self.namespaces = {}
        self.namespace_watches = []
        self.namespace_requests = []
        self.rv = "100"
        self.lists = []  # (status, body, retry_after)
        self.watches = []
        self.requests = []  # (time, params, authorization)
        self.closed = threading.Event()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.server.api = self
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def add(self, *objects):
        for o in objects:
            store = self.slices if "addressType" in o else self.services
            if o.get("kind") == "Namespace":
                store = self.namespaces
            store[(o["metadata"].get("namespace"), o["metadata"]["name"])] = o

    def resource(self, path):
        """The objects, watch scripts and requests of the resource at path."""
        if path.endswith("/endpointslices"):
            return self.slices, self.slice_watches, self.slice_requests
        if path.endswith("/namespaces"):
            return self.namespaces, self.namespace_watches, self.namespace_requests
        return self.services, self.watches, self.requests

    def close(self):
        self.closed.set()
        self.server.shutdown()
        self.server.server_close()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        api = self.server.api
        url = urllib.parse.urlsplit(self.path)
        params = dict(urllib.parse.parse_qsl(url.query))
        auth = self.headers.get("Authorization")
        self.objects, watches, requests = api.resource(url.path)
        requests.append((time.monotonic(), params, auth))
        if params.get("watch") != "1":
            self.list(api, params)
        elif watches:
            self.watch(api, watches.pop(0))
        elif params.get("sendInitialEvents") == "true":
            self.watch(api, [("initial",), ("synced",), ("hang",)])
        else:
            self.watch(api, [("hang",)])

    def send_json(self, status, body, retry_after=None):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if retry_after:
            self.send_header("Retry-After", str(retry_after))
        self.end_headers()
        self.wfile.write(data)

    def list(self, api, params):
        if api.lists:
            return self.send_json(*api.lists.pop(0))
        items = [self.objects[key] for key in sorted(self.objects)]
        start, limit = int(params.get("continue", 0)), int(params["limit"])
        meta = {"resourceVersion": api.rv}
        if start + limit < len(items):
            meta["continue"] = str(start + limit)
        self.send_json(200, {"metadata": meta, "items": items[start : start + limit]})

    def watch(self, api, script):
        if script and script[0][0] == "status":
            status, retry_after = (script[0][1:] + (None,))[:2]
            return self.send_json(
                status, {"code": status, "message": "scripted"}, retry_after
            )
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        try:
            for action, *args in script:
                self.act(api, action, args)
            self.wfile.write(b"0\r\n\r\n")
        except (BrokenPipeError, ConnectionResetError):
            pass
        self.close_connection = True

    def act(self, api, action, args):
        if action == "initial":
            for key in sorted(self.objects):
                self.send_event(("event", "ADDED", self.objects[key]))
        elif action == "synced":
            self.send_event(bookmark(api.rv, initial_events_end=True))
        elif action == "event":
            self.send_event((action, *args))
        elif action == "sleep":
            time.sleep(args[0])
        elif action == "wait":
            while not (args[0].wait(0.05) or api.closed.is_set()):
                pass
        elif action == "hang":
            api.closed.wait()

    def send_event(self, event):
        line = json.dumps({"type": event[1], "object": event[2]}).encode() + b"\n"
        self.wfile.write(b"%x\r\n%s\r\n" % (len(line), line))
        self.wfile.flush()
