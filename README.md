```
  ██████╗ ██████╗ ███████╗██████╗ ███╗   ██╗███████╗
  ██╔══██╗██╔══██╗██╔════╝██╔══██╗████╗  ██║██╔════╝
  ██████╔╝██████╔╝█████╗  ██║  ██║██╔██╗ ██║███████╗
  ██╔══██╗██╔═══╝ ██╔══╝  ██║  ██║██║╚██╗██║╚════██║
  ██████╔╝██║     ██║     ██████╔╝██║ ╚████║███████║
  ╚═════╝ ╚═╝     ╚═╝     ╚═════╝ ╚═╝  ╚═══╝╚══════╝
           ⚡ BPF-Powered DNS Resolution ⚡
```

bpfdns answers DNS queries in BPF. A small loader attaches the program to a
network device and fills BPF hash maps with the names to answer: their `A` and
`AAAA` records, and `CNAME` and `SRV` records that it encodes for BPF to copy.
Queries for any other name pass through unchanged, unless a [zone](#zones)
holds the name.

- **XDP** (`--attach_point=xdp`) answers queries arriving on the device and
  sends the reply back out of it with `XDP_TX`.
- **TCX egress** (`--attach_point=tc`) answers queries leaving the host through
  the device and redirects the reply to the device's ingress, so local clients
  are answered without the query leaving the host.
- **Conditional forwarding** (`--redirect_suffix`, TCX only) sends the queries
  for names under a suffix that bpfdns does not answer to another DNS server,
  and gives its replies the original server's address back; see
  [Conditional forwarding](#conditional-forwarding).

## Limitations

- UDP queries over IPv4 (without IP options) or IPv6, with a single question.
- Queries of class `IN` with opcode `QUERY` only; other packets pass through. A
  listed name without records of the asked type passes through, or gets an
  empty answer in a zone; `A` and `AAAA` queries always get one, but queries of
  any type for a [`pass`](#zones) name pass through.
- NXDOMAIN and empty answers carry no `SOA` record, so resolvers should not
  cache them (RFC 2308).
- Up to 32 `A` and 32 `AAAA` records per name, and 10000 names. The loader
  keeps a name's `SRV` records, and a `CNAME` with its target's addresses, up
  to 32 records and 1024 bytes, and drops the rest. A reply holds the records
  that fit in 512 bytes, or in up to 1232 bytes for a client that sends an EDNS
  record, and under XDP also in the size of the query plus 192 bytes; the
  transaction ID picks the first address, so a name with more addresses gets a
  rotating subset. No reply of bpfdns sets the TC flag: the client would retry
  over TCP, which bpfdns does not answer, and the server behind it may not know
  the name or may not exist. The target's replies to forwarded queries may set
  it, and the client then retries over TCP with its own server.
- Replies to forwarded queries that arrive fragmented, or with IPv4 options or
  IPv6 extension headers, keep the target's address, so clients drop them.
- Names match regardless of the case of their ASCII letters, and the reply
  repeats the question as asked.

## Security considerations

- XDP answers queries from any source to any destination address before the
  firewall sees them; attach it only to devices that face trusted clients.
- TC answers UDP queries to port 53 that leave the device, whichever server
  they are sent to, including queries forwarded from containers and VMs.
- With `--dns_servers`, both modes answer only queries sent to the listed
  addresses.
- Whoever can write the names file or the directory of the pinned maps controls
  the answers; make both writable by root only.
- bpfdns answers only over UDP, so it cannot force its answers on clients: a
  client gets the real ones over TCP or DNS over HTTPS.
- Answers are not signed. Replies to EDNS queries carry an EDNS record without
  options.

## Requirements

- Linux 6.4 or newer for XDP, 6.6 or newer for TCX.
- To build: make, clang, bpftool, libbpf 1.3 or newer, Linux UAPI headers 6.6
  or newer, a C++17 compiler, gflags, fmt and nlohmann/json; GoogleTest for the
  tests.

```
# Debian 13
sudo apt install make clang bpftool libbpf-dev g++ libgflags-dev libfmt-dev nlohmann-json3-dev libgtest-dev
# Ubuntu 24.04, whose bpftool comes with the kernel tools
sudo apt install make clang linux-tools-generic libbpf-dev g++ libgflags-dev libfmt-dev nlohmann-json3-dev libgtest-dev
export BPFTOOL=$(ls /usr/lib/linux-tools/*/bpftool | head -n1)
# Fedora
sudo dnf install make clang bpftool libbpf-devel gcc-c++ gflags-devel fmt-devel json-devel gtest-devel
```

## Build

```
make
```

This builds `build/dns_loader`.

## Usage

The names to answer are a JSON object keyed by name, with an optional TTL in
seconds; see `bpfdns/example.json`. A name may also have `SRV` records, or a
`CNAME` as its only record:

```json
{
  "example.com": {"A": ["192.0.2.1"], "AAAA": ["2001:db8::1"], "ttl": 30},
  "_http._tcp.example.com": {
    "SRV": [{"priority": 0, "weight": 100, "port": 80, "target": "example.com"}]
  },
  "www.example.com": {"CNAME": "example.com"}
}
```

The `CNAME` answers queries of every type, followed by the target's addresses
for `A` and `AAAA` queries when the file lists the target.

Run the loader as root. It keeps the program attached until it is stopped, and
every 5 seconds prints the number of `A`, `AAAA`, NXDOMAIN and other replies
sent so far. In TC mode, the default, attach it to the device through which the
host sends its DNS queries:

```
sudo ./build/dns_loader --tc_device_name=eth0 --json_file_path=bpfdns/example.json
```

The loader reads the JSON file only when it starts. With `--reload_names`, it
checks the file every 5 seconds and, when its modification time changes, loads
it again and removes the names that are no longer in it; if the file is
invalid, the current names stay.

### Zones

`"zone": true` on one name makes bpfdns answer for every name under it: a query
of any type for a name in the zone that the file does not list gets NXDOMAIN
instead of passing through, and a listed name gets an empty answer to types it
has no records of. The zone's own name is answered like any other listed name:

```json
{
  "example.internal": {"zone": true},
  "www.example.internal": {"A": ["192.0.2.1"]}
}
```

Here `ftp.example.internal` gets NXDOMAIN, and an `A` query for
`example.internal` an empty answer. If a reload fails, the zone is cleared until
one succeeds, so that names not loaded pass through instead.

`"pass": true` on a name without records makes queries of any type for it pass
through unchanged, even in the zone.

To try it without changing the host's network, attach it to one end of a veth
pair between two network namespaces and query an address at the other end. The
commands need `ip` and `dig`, from iproute2 and bind9-dnsutils (iproute and
bind-utils on Fedora):

```
sudo ip netns add bpfdns-client
sudo ip netns add bpfdns-server
sudo ip link add veth0 netns bpfdns-client type veth peer name veth1 netns bpfdns-server
sudo ip -n bpfdns-client addr add 10.0.0.1/24 dev veth0
sudo ip -n bpfdns-server addr add 10.0.0.2/24 dev veth1
sudo ip -n bpfdns-client link set veth0 up
sudo ip -n bpfdns-server link set veth1 up
sudo ip netns exec bpfdns-client ./build/dns_loader --tc_device_name=veth0 --json_file_path=bpfdns/example.json &
sleep 1
sudo ip netns exec bpfdns-client dig +short @10.0.0.2 example.com
kill %1
sudo ip netns del bpfdns-client
sudo ip netns del bpfdns-server
```

`dig` prints `192.0.2.1` and `192.0.2.2` from `bpfdns/example.json`, although
nothing listens on 10.0.0.2.

In XDP mode on a veth device, the replies are dropped unless the peer device
also has an XDP program attached, but they are still counted as sent.

With `--pin_maps`, the loader reuses the maps pinned at the two paths below or
pins new ones, and leaves them pinned when it exits; remove them with
`sudo rm /sys/fs/bpf/dns_map /sys/fs/bpf/dns_stats`, also before running a
version whose maps differ. Other processes can change the pinned name map, but
the JSON file stays authoritative: when the loader starts and whenever it loads
the file again, it removes the names that are not in it.

| Flag | Default | Meaning |
|---|---|---|
| `--attach_point` | `tc` | `tc` or `xdp` |
| `--tc_device_name` | `eth0` | Device to attach to, in both modes; may be empty with `--pin_dir` |
| `--json_file_path` | | Names to answer |
| `--ttl` | `3600` | TTL of names without a `ttl` key |
| `--pin_maps` | `false` | Pin the maps, or reuse the pinned ones |
| `--map_pin_path` | `/sys/fs/bpf/dns_map` | Pin path of the name map |
| `--stats_pin_path` | `/sys/fs/bpf/dns_stats` | Pin path of the answer counters |
| `--reload_names` | `false` | Load the JSON file again when it changes |
| `--heartbeat_file` | | Answer only while this file is fresh; needs `--reload_names` |
| `--heartbeat_max_age_s` | `30` | Age at which the heartbeat turns stale, and how long answers last after a check |
| `--dns_servers` | | Answer only queries sent to these comma-separated addresses, or with `auto` to the `nameserver`s in `/etc/resolv.conf` |
| `--pin_dir` | | Run as a node agent with this bpffs directory; `tc` only |
| `--netns_dir` | `/run/netns` | Network namespaces to attach to with `--pin_dir` |
| `--netns_device` | `eth0` | Device to attach to in each of them |
| `--migrate_pinned_links` | `false` | Move existing links to the current program in node mode |
| `--cleanup_pinned_links` | `false` | Unpin stale or redundant links in node mode |
| `--redirect_suffix` | | Forward unanswered queries for names under this suffix to `--redirect_to`; `tc` only |
| `--redirect_to` | | `<IPv4>[:port]` and/or `[<IPv6>][:port]`, comma-separated; the port defaults to 53 |
| `--redirect_lease_s` | `0` | With `--pin_dir`, stop forwarding this many seconds, more than 1, after the last renewal; 0 never |

With `--heartbeat_file`, queries are answered only while the names are known to
be current. Every 5 seconds the loader checks that the heartbeat file was
modified in the last `--heartbeat_max_age_s` seconds and that the JSON file as
it is now is loaded; each passing check keeps answers on for another
`--heartbeat_max_age_s` seconds. When the process that writes the names stops
touching the heartbeat file, a reload fails or the loader exits, queries pass
through again.

With `--dns_servers`, only queries sent to one of up to 16 listed addresses are
answered; queries to any other server, for example from clients configured with
another resolver or `dig @server`, pass through unchanged. `auto` reads the
`nameserver` lines of `/etc/resolv.conf` once, when the loader starts.

With `--pin_dir`, the loader runs as a node agent, for example in a Kubernetes
DaemonSet, and needs `--json_file_path` and `--reload_names`. Only one loader
can use the directory at a time, and a loader exits when its directory is
removed or replaced. `--tc_device_name` may be empty, the JSON file may be
missing or invalid at the start, both files are checked every second, and
statistics print every 60 seconds. Every second it also attaches the program at
TCX egress, ahead of other programs, to `--netns_device` in each network
namespace in `--netns_dir` whose device is a veth or netkit, and pins the link in
`<pin_dir>/links`. With `--migrate_pinned_links`, the loader moves pinned links
from older programs to the current program once it answers. With
`--cleanup_pinned_links`, it unpins links whose network namespace or device is
gone, and redundant links detected during migration. Both flags default to
`false`. Restart without either flag to stop that behavior; this does not undo
prior moves or unpins. The links stay attached when the loader stops (with
`--heartbeat_file` they stop answering); `rm -rf <pin_dir>` detaches them.

## Kubernetes

On Kubernetes, bpfdns answers the names of ClusterIP Services
(`<service>.<namespace>.svc.<cluster domain>`) in each pod, and every other
query goes to the cluster DNS, such as CoreDNS, unchanged; with
[`--zone`](#without-coredns), it answers all of `svc.<cluster domain>`. The
DaemonSet in `deploy/kubernetes/bpfdns.yaml` runs a pod on every node with:

- `service_watcher` (`bpfdns/k8s/service_watcher.py`, Python 3 standard library
  only, unprivileged), which watches the Services, writes their names to
  `/run/bpfdns/names.json` and touches `/run/bpfdns/heartbeat` while they are
  current. It takes the cluster domain from the search list in
  `/etc/resolv.conf` unless `--cluster_domain` is set, and leaves the
  namespaces in `--exclude_namespaces` to the cluster DNS; `--help` lists all
  flags.
- `dns_loader --pin_dir`, which attaches the program to `eth0` in every network
  namespace in the node's `/run/netns` and answers only queries sent to the
  cluster DNS addresses, the `nameserver`s in its `/etc/resolv.conf`. Answers
  stop within a minute, and pods fall back to the cluster DNS, when the watcher
  stops touching the heartbeat (for example after 2 minutes without word from
  the API server), when the loader exits or when bpfdns is removed. The loader
  unpins the links of deleted pods, and a restarted loader, for example after an
  upgrade, moves the links to its program once it answers.
- an init container that mounts a bpffs at `/sys/fs/bpf` if the node has none.

The pod is ready while the heartbeat is fresh, and the watcher is restarted
after 5 minutes without it. Pods with `hostNetwork` are not covered.

The pods run at the `system-node-critical` priority, so that they can preempt
other pods to fit on a full node and the kubelet does not evict them when the
node runs short of memory or disk; clusters such as GKE admit that priority
outside `kube-system` only with a quota like the manifest's ResourceQuota.

Requirements:

- Linux 6.6 or newer, with bpffs.
- containerd or CRI-O, with pod network namespaces in `/run/netns`.
- Pods whose `eth0` is a veth or netkit device.
- Queries that leave the pods addressed to the cluster DNS IP. Cilium's
  kube-proxy replacement rewrites that IP to a CoreDNS pod's in the pod itself
  unless `socketLB.hostNamespaceOnly=true` is set; without it, remove
  `--dns_servers=auto` to answer queries sent to any server.
- Kubernetes 1.30 or newer for the loader's `appArmorProfile: Unconfined` (with
  SELinux type `spc_t`): the runtime's default confinement denies pinning under
  `/sys/fs/bpf`. On older clusters, use the annotation
  `container.apparmor.security.beta.kubernetes.io/loader: unconfined` instead.

To install a release, apply the manifest attached to it, which pins the
release's image in the GitHub Container Registry by digest. The images are
built for amd64, so the manifest runs bpfdns only on amd64 nodes, and pods on
other nodes query the cluster DNS as before:

```
kubectl apply -f https://github.com/facebookexperimental/bpfdns/releases/latest/download/bpfdns.yaml
```

For a specific release, replace `latest/download` with `download/vX.Y.Z`. To
upgrade, apply the manifest of the newer release.

`deploy/kubernetes` is also a kustomize base, in which the image is named
`bpfdns`. For example, `kubectl apply -k <directory>` with this
`kustomization.yaml` in the directory installs release `vX.Y.Z` on amd64 nodes
with an argument added to the watcher, the first container:

```yaml
resources:
  - https://github.com/facebookexperimental/bpfdns//deploy/kubernetes?ref=vX.Y.Z
images:
  - name: bpfdns
    newName: ghcr.io/facebookexperimental/bpfdns
    newTag: vX.Y.Z
patches:
  - target:
      kind: DaemonSet
      name: bpfdns
    patch: |-
      - op: add
        path: /spec/template/spec/nodeSelector/kubernetes.io~1arch
        value: amd64
      - op: add
        path: /spec/template/spec/containers/0/command/-
        value: --apiserver=https://192.0.2.1:6443
```

To run your own build, for example on other architectures, push the image to a
registry that the nodes can pull from and set it in the overlay's `images`
entry, without the `kubernetes.io/arch` patch, or apply the manifest with it:

```
docker build -t registry.example.com/bpfdns .
docker push registry.example.com/bpfdns
sed 's|image: bpfdns|image: registry.example.com/bpfdns|' deploy/kubernetes/bpfdns.yaml | kubectl apply -f -
```

The watcher connects to the API server at `KUBERNETES_SERVICE_HOST`, a
ClusterIP. If the nodes cannot reach ClusterIPs from their own network
namespace, add `--apiserver=https://<address>:<port>` to its arguments.

To verify, check that the pods are ready and that the loader logs the network
namespaces it attaches to and, every 60 seconds, the number of answered queries:

```
kubectl -n bpfdns get pods -o wide
kubectl -n bpfdns logs <bpfdns pod> -c loader
```

For the names it answers, bpfdns differs from CoreDNS:

- Corefile customizations, such as `rewrite`, `template` or the `kubernetes`
  plugin's `namespaces`, `ignore empty_service` and `ttl` options, do not
  apply, and the queries do not show up in CoreDNS logs and metrics. Match a
  custom TTL with the watcher's `--ttl` (5 by default), and leave customized
  namespaces to CoreDNS with `--exclude_namespaces`.
- Without `--zone`, only exact names are answered, so search list candidates
  before the matching one still go to CoreDNS: `web.other` from namespace
  `default` asks CoreDNS for `web.other.default.svc.cluster.local` first.
- A NetworkPolicy that limits egress to the cluster DNS does not stop the
  answers, which are made inside the pod.

### Without CoreDNS

With the watcher's `--zone`, bpfdns itself answers the names in
`svc.<cluster domain>`, so that the cluster DNS only has to answer the other
names and the queries that pass through, noted below:

- ClusterIP Services, with an `SRV` record for each named port;
- headless Services, with the addresses of their ready endpoints; a name for
  each endpoint, after its hostname, such as a StatefulSet pod's
  `<pod>.<service>.<namespace>.svc.<cluster domain>`, or after its address with
  dashes, as CoreDNS names it; and `SRV` records of their named ports that
  point to those names;
- ExternalName Services that point to one of these names, with a `CNAME`
  followed by that name's addresses; queries for the others, such as those that
  point outside the cluster or to another ExternalName Service, pass through;
- empty answers for `svc.<cluster domain>` and
  `<namespace>.svc.<cluster domain>` for each namespace, and NXDOMAIN for any
  other name under `svc.<cluster domain>`.

The watcher then also lists and watches EndpointSlices and namespaces, which the
manifest's ClusterRole allows, and refuses `--exclude_namespaces`. If the
ClusterRole does not allow namespaces, as an older manifest's may not, it logs a
warning and answers only namespaces with Services until restarted. It reads only
the EndpointSlices with the label `service.kubernetes.io/headless`, which
Kubernetes sets for headless Services with a selector: a headless Service
without one gets empty answers unless the EndpointSlices made for it carry the
label. A headless Service's name holds at most 32 addresses of each family, and
its `SRV` names the records that fit in 32 records and 1024 bytes, each record
taking 20 bytes plus the length of its target: about 18 for targets such as
`web-0.web.default.svc.cluster.local`, or 15 for dashed IPv6 endpoint names
such as `fd00-10-244-1--1a.web.default.svc.cluster.local`. With more
endpoints than that, every node answers with the same ones, the first in sorted
order. When the names do not fit in `--max_names`, or their `SRV` and `CNAME`
records in `--max_rrsets`, the watcher leaves the zone out and lists only the
addresses of Services with cluster IPs, and every other name goes to the
cluster DNS again.

The zone is `svc.<cluster domain>`, so the other names in the cluster domain,
such as pod names (`<a-b-c-d>.<namespace>.pod.<cluster domain>`),
`dns-version.<cluster domain>` and names that a Corefile adds, pass through to
the cluster DNS, as do reverse (`PTR`) queries and queries over TCP.

Without a cluster DNS behind bpfdns, queries that pass through go unanswered.
Add `--zone` to the watcher's arguments, and remove `--heartbeat_file` from the
loader's, so that it keeps answering with the last names it loaded while the
watcher cannot reach the API server. In this setup:

- The pods' search list may hold only `<namespace>.svc.<cluster domain>` and
  `svc.<cluster domain>`, set with `dnsPolicy: None` and a `dnsConfig`, since
  kubelet always adds the cluster domain: the cluster domain itself and node
  domains are outside the zone. With `ndots:5`, glibc tries a name with fewer
  than 5 dots under each search domain first, and gives up the whole lookup
  when the query for a candidate outside the zone passes through and gets an
  ICMP port unreachable: `getent ahosts` of a Service's full name fails,
  although `dig` of it gets the answer. Names written with a trailing dot skip
  the search list. The `dnsConfig` must also list the cluster DNS address as a
  nameserver: with `--dns_servers=auto`, bpfdns answers only queries sent to it.
- Nothing expires stale answers: pods get the last names loaded for as long as
  the watcher cannot write new ones, and after bpfdns is removed.
- A new pod's first lookups can go unanswered: the loader looks for new network
  namespaces to attach to once a second.
- Above `--max_names` or `--max_rrsets`, every query in `svc.<cluster domain>`
  goes unanswered except those for the addresses of Services with cluster IPs,
  but glibc finds such a Service only if the first search candidate matches, as
  a short name in the pod's own namespace does, or the name has a trailing dot.

To uninstall, delete the objects with the manifest that you applied, or with
`kubectl delete -k <directory>` for an overlay, and then remove the pins on
every node, which detaches the programs; until then they stay attached and pass
all queries through, or, without `--heartbeat_file`, keep answering with the
last names they loaded; they also keep
[forwarding](#the-lease-and-uninstalling) unless a lease is set:

```
kubectl delete -f https://github.com/facebookexperimental/bpfdns/releases/latest/download/bpfdns.yaml
rm -rf /sys/fs/bpf/bpfdns  # on each node
```

## Conditional forwarding

With `--redirect_suffix` and `--redirect_to`, bpfdns sends the queries for
names under a suffix that it does not answer to another DNS server, the target,
instead of the server they were sent to. Clients keep their configuration, and
their server no longer sees those queries:

```
sudo ./build/dns_loader --tc_device_name=eth0 --dns_servers=auto \
  --redirect_suffix=example.net \
  --redirect_to='192.0.2.53:5353,[2001:db8::53]:5353'
```

- The suffix matches itself and the names under it, on label boundaries and
  regardless of the case of ASCII letters: `www.Example.NET` is forwarded,
  `xexample.net` is not. Only queries that bpfdns could answer are forwarded:
  UDP, class `IN`, opcode `QUERY` and one question, sent to one of the
  `--dns_servers` if set.
- Answers keep priority: a listed name's `A` and `AAAA` records, `SRV` and
  `CNAME` records, and a zone's NXDOMAIN and empty answers. Other types of
  listed names outside a zone, `pass` names, `SRV` and `CNAME` records of which
  none fits in the reply and queries with an unknown EDNS version are forwarded,
  and so are all names under the suffix while answers are off with a stale
  `--heartbeat_file`. The loader warns at each load when the zone contains the
  suffix.
- `--redirect_to` takes one IPv4 and one IPv6 address at most, as IP literals
  with IPv6 in brackets, each with an optional port, 53 by default. Queries of a
  family without a target pass through. Queries from the target's address, and
  queries already sent to the target, are not forwarded.
- The query's destination address and port are rewritten in place, and its
  client address, port and DNS ID are recorded with its server. At TCX ingress,
  ahead of other programs, `tcx_dns_reply` gives the target's replies to such a
  query the server's address and port 53 back, if they arrive within 10 seconds,
  before conntrack and the socket lookup see them.
- The loader logs `Redirecting queries for names under example.net to
  192.0.2.53:5353, [2001:db8::53]:5353` and the size of the flow map, 256
  entries per possible CPU, at least 65536 and at most 262144.

In device mode, as above, `--json_file_path` may be empty, and the loader sends
forwarded queries along the route to the target with `bpf_redirect_neigh`. Its
links and maps go away when it exits.

In node mode, `--tc_device_name` must be empty, and in each network namespace
the loader pins a link of `tcx_dns_reply` under `<pin_dir>/reply_links` before
it creates the egress link, which it creates only once the reply link exists.
Forwarded queries keep their MACs. The settings, flows and counters are pinned
as `redirect_v1`, `redirect_flows_v1` and `redirect_stats_v1` in `<pin_dir>`,
and every loader reuses them if they match its own maps, so a new loader's
settings apply at once to the programs still on pods' links, and replies are
restored whichever program handles them; otherwise it turns the old ones off and
pins new ones. Reply links move together with egress links, and a pod whose
egress link is on a program of a release without forwarding starts forwarding
once `--migrate_pinned_links` moves it to the new program. On Kubernetes, add
the flags to the loader, the second container:

```yaml
patches:
  - target:
      kind: DaemonSet
      name: bpfdns
    patch: |-
      - op: add
        path: /spec/template/spec/containers/1/command/-
        value: --redirect_suffix=example.net
      - op: add
        path: /spec/template/spec/containers/1/command/-
        value: --redirect_to=192.0.2.53:5353,[2001:db8::53]:5353
```

### Prerequisites

TCP queries, including the retry after a reply with the TC flag, go to the
client's server. Check each of these before forwarding:

- When answers can exceed 512 bytes, for musl or for glibc without `options
  edns0`, or clients use TCP (`options use-vc`), the cluster DNS must forward
  the suffix to the same target. Without CoreDNS, those lookups fail. Check
  that `kubectl -n kube-system get configmap coredns -o yaml` has a server
  block for `example.net:53` with `forward . 192.0.2.53:5353`, and that `dig
  +tcp www.example.net` in a pod gets the target's answer.
- NetworkPolicies must allow the pods' egress to the target's address and port.
  Check with `dig @192.0.2.53 -p 5353 www.example.net` in a pod: bpfdns leaves
  queries sent to the target alone.
- Cilium's DNS proxy, which `toFQDNs` and L7 DNS rules rely on, sees forwarded
  queries only if the target's port is 53 and a rule selects its address. Check
  that `cilium-dbg fqdn cache list` in the Cilium agent lists names under the
  suffix after a pod looks them up.
- Node firewalls must allow the target's address and port. The `dig @192.0.2.53`
  check above crosses them too; run it on a node for device mode.
- A ClusterIP target needs a node that translates Service addresses per packet:
  kube-proxy, or Cilium with `socketLB.hostNamespaceOnly=true`, which `kubectl
  -n kube-system get configmap cilium-config -o yaml | grep
  bpf-lb-sock-hostns-only` shows. In device mode it cannot work, since NAT of
  local traffic happens before TCX egress. Prefer a pod, node or VIP address.
- The target must cap UDP replies at 1232 bytes, as BIND, Unbound, Knot and
  PowerDNS do by default, since fragmented replies are not restored. Check that
  `dig @192.0.2.53 -p 5353 +bufsize=4096` of a large answer shows `MSG SIZE
  rcvd` of at most 1232, or the `tc` flag.

Then check that `getent hosts www.example.net` in a pod resolves, and that the
loader's `Redirected queries` and `Restored replies` grow together.

With the usual `ndots:5`, a pod's lookup of `www.example.net` first tries the
name under each search domain, such as
`www.example.net.default.svc.cluster.local`. Those names are not under the
suffix, so they go to the cluster DNS, or get NXDOMAIN from bpfdns in
`svc.<cluster domain>` with the watcher's `--zone`. To skip them, look up names
with a trailing dot, or set a lower `ndots` in the pod's `dnsConfig`.

### The lease and uninstalling

In node mode, pinned programs keep forwarding when the loader stops, also after
bpfdns is deleted, until the pins are removed or a lease runs out; forwarding
does not depend on the heartbeat. With `--redirect_lease_s=N`, N above 1, the
loader renews a lease every second, and the programs stop forwarding N seconds
after the last renewal, so queries go to their own servers again; that is
correct only if those resolve the suffix. Replies to queries forwarded before
are still restored.

To stop forwarding, remove `--redirect_suffix` and `--redirect_to`, without which
the loader ignores `--redirect_lease_s`: the next loader logs `Stopped
redirecting in the programs that use <pin_dir>/redirect_v1`, which takes effect
in every program at once, and with `--cleanup_pinned_links` unpins the reply
links. With the lease at 0, do this before uninstalling, or remove the pins on
every node as shown under [Without CoreDNS](#without-coredns). The forwarding
maps, among them the flow map, stay pinned until their pins are removed.

### Host mode

On a host, run the loader in device mode on the device that leads to the
target:

- Forwarded queries leave through the device. The loader refuses to start if a
  target's route is not unicast or leaves through another device, for example
  `Not redirecting to 192.0.2.53:5353: its route leaves through eth1, not
  eth0`, and every minute warns when that changes.
- Queries to a local stub resolver, such as systemd-resolved on 127.0.0.53, go
  over `lo` and never reach the device. List its upstream servers, which
  `resolvectl dns` shows, in `--dns_servers` instead of `auto`.
- NAT of local traffic happens before TCX egress and is undone after TCX
  ingress, so `--dns_servers` must hold a server's address after DNAT. Other tcx
  programs that rewrite DNS traffic must run before bpfdns on egress and after
  its reply program on ingress, as programs attached before the loader starts
  do; those before it on egress see a forwarded query twice, as
  `bpf_redirect_neigh` sends it through egress again.

On Kubernetes, node mode covers only the pods in `/run/netns`. For node daemons
and `hostNetwork` pods that use the node's nameservers, add a loader in device
mode on the node's uplink, here `eth0`, with those nameservers rather than
`auto`, as the bpfdns pod's `/etc/resolv.conf` lists the cluster DNS. Pods'
forwarded queries pass it, and its `Unmatched replies` include their replies.
Queries to the cluster DNS are translated to a CoreDNS pod's address before
they reach the uplink, so only the forward stanza covers them. Add this to the
patch:

```yaml
      - op: add
        path: /spec/template/spec/containers/-
        value:
          name: host-loader
          image: bpfdns
          command:
            - dns_loader
            - --tc_device_name=eth0
            - --dns_servers=<the node's nameservers>
            - --redirect_suffix=example.net
            - --redirect_to=192.0.2.53:5353,[2001:db8::53]:5353
          resources:
            requests:
              cpu: 10m
              memory: 32Mi
            limits:
              memory: 128Mi
          securityContext:
            privileged: true
```

### Bridge CNIs

Node mode keeps the MACs of forwarded queries, which on CNIs that route each
pod through its own veth or netkit pair lead to the host. On bridge CNIs, such
as flannel, the bridge plugin and kubenet, a query sent to a server on the
pod's subnet, such as a CoreDNS pod on the same node, still goes to that
server's MAC and is lost. ClusterIPs and NodeLocal DNSCache's address go
through the gateway. The loader warns once per network namespace: `Warning:
redirected queries to <servers> in <netns> may be lost: on-link on eth0`.

### Security

- Replies from the target carry the server's address, so clients cannot tell
  who answered. Without `--dns_servers`, queries sent to any server are
  forwarded, and the loader warns: `dig @1.1.1.1 www.example.net` gets the
  target's answer as if from 1.1.1.1.
- Trust moves from the path to the server to the path to the target: whoever
  controls the target or the network to it controls the answers under the
  suffix. A spoofed reply must still come from the target's address and port
  and match a pending query's client address, port and DNS ID.
- Only root sets the flags; the names file that the unprivileged watcher writes
  cannot forward. Whoever can write the pinned maps can forward any name to any
  server: pins are readable and writable by root only, and the pin directory
  must be writable by root only.

### Statistics

With forwarding, the loader's statistics end with these counters, which in node
mode cover every pod and carry over to the next loader that reuses the maps:

```
Redirected queries:    120
Restored replies:      118
Unmatched replies:     2
Truncated replies:     1
Fragmented replies:    0
```

- Redirected queries: queries sent to the target.
- Restored replies: replies given their server's address back.
- Unmatched replies: replies from the target's address and port without a
  pending query, such as replies to queries sent to the target, duplicates, and
  replies after 10 seconds or after the full flow map dropped their query.
- Truncated replies: restored replies with the TC flag, after which the client
  retries over TCP with its server.
- Fragmented replies: replies from the target left unchanged because they are
  fragmented or carry IPv4 options or IPv6 extension headers.

A target that does not answer makes lookups under the suffix time out, as a dead
server would. Every minute, the loader warns when at least 10 queries were
forwarded but no reply was restored: `Warning: 12 queries were redirected in the
last 60s, but no reply was restored`. To alert, match that warning in the
loader's log, and compare the counters of two statistics a few minutes apart on
each node: alert when `Restored replies` grew by much less than `Redirected
queries`, for example under 90%, or when `Fragmented replies` grew, and watch
`Truncated replies` for clients that need the forward stanza.

## Tests

`make check` builds the tests and runs the loader's unit tests. The BPF tests
run both programs with `BPF_PROG_TEST_RUN`, which needs root:

```
make check
sudo ./build/dns_bpf_test
```

The Service watcher tests need Python 3.9 or newer:

```
python3 -m unittest bpfdns.k8s.test.service_watcher_test
```

## Contributing

See the [CONTRIBUTING](CONTRIBUTING.md) file for how to help out.

## License

bpfdns is licensed under the GNU General Public License version 2, as found in
the [LICENSE](LICENSE) file.
