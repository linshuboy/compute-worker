"""Opt-in kernel test. Veth pairs stand in for decrypted Tailscale and LAN links.
Run only in a disposable Docker container with iproute2, iptables-nft, nft,
Python and procps, e.g. from the project root:

docker run --rm --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN \
  --security-opt apparmor=unconfined --entrypoint unshare \
  -v "$PWD/src/network.py:/work/src/network.py:ro" \
  -v "$PWD/tests/network_netns.py:/work/tests/network_netns.py:ro" \
  -w /work kindest/node:v1.34.0 -mpnf --mount-proc python3 -B tests/network_netns.py
"""
import ctypes
import json
from pathlib import Path
import socket
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import network


A, B, C, D = ("100.64.0." + str(i) for i in range(1, 5))
CONTROL, PUBLIC = "100.64.0.5", "203.0.113.42"
INTERNAL, LAN, LAN2 = "192.0.2.10", "192.168.20.2", "192.168.20.3"
VXLAN = 4790
HOST = {A: "a", B: "b", C: "c", D: "d"}
WORKER = {node: "worker-" + host for node, host in HOST.items()}
STATIONS = (A, B)


def firewall(node):
    return WORKER[node] + "-gw" if node in STATIONS else HOST[node]


def run(ns, *args):
    prefix = ["nsenter", "--net=/run/netns/" + ns] if ns else []
    return subprocess.run([*prefix, *args], text=True, stdout=subprocess.PIPE, check=True, timeout=30).stdout


def ip(ns, *args):
    return run(ns, "ip", *args)


def connect(ns, dev, address, switch):
    port = switch + ns
    ip(None, "link", "add", port, "type", "veth", "peer", "name", dev, "netns", ns)
    ip(None, "link", "set", port, "master", switch, "up")
    ip(ns, "addr", "add", address, "dev", dev)
    ip(ns, "link", "set", dev, "up")


def topology():
    for switch in ("overlay", "physical"):
        ip(None, "link", "add", switch, "type", "bridge")
        ip(None, "link", "set", switch, "up")
    for ns in (*HOST.values(), "control", "lan"):
        ip(None, "netns", "add", ns)
        ip(ns, "link", "set", "lo", "up")
    connect("control", network.TUN, CONTROL + "/10", "overlay")
    connect("lan", "eth0", LAN + "/24", "physical")
    # Simulated public and misrouted cluster destinations terminate on the LAN.
    for addr in (PUBLIC, CONTROL, INTERNAL, B, LAN2):
        ip("lan", "addr", "add", addr + "/32", "dev", "lo")
    ip("lan", "route", "add", "default", "via", "192.168.20.11")
    for i, (node, host) in enumerate(HOST.items(), 1):
        connect(host, network.TUN, node + "/10", "overlay")
        connect(host, "lan0", f"192.168.20.{i + 10}/24", "physical")
        ip(host, "route", "add", "default", "via", LAN)
        run(host, "sysctl", "-qw", "net.ipv4.ip_forward=1")
        run(host, "iptables", "-P", "FORWARD", "DROP")
        # Tailscale marks incoming forwarded packets before its postrouting
        # MASQUERADE. The independent gateway must still see the peer address.
        run(host, "iptables", "-A", "FORWARD", "-i", network.TUN, "-j", "MARK", "--set-xmark", "0x40000/0xff0000")
        run(host, "iptables", "-A", "FORWARD", "-m", "mark", "--mark", "0x40000/0xff0000", "-j", "ACCEPT")
        run(host, "iptables", "-t", "nat", "-A", "POSTROUTING", "-m", "mark", "--mark", "0x40000/0xff0000", "-j", "MASQUERADE")
        run(host, "nft", "add", "table", "ip", "unrelated")
        run(host, "nft", "add", "chain", "ip", "unrelated", "retained")


def configure(node, action, others=()):
    # Hosts share the container's filesystem. Give each its own worker
    # namespace name and state directory while running the production entrypoints.
    peers = [dict(internalIP=INTERNAL, tailnetIP=CONTROL)]
    peers.extend(dict(internalIP=addr, tailnetIP=addr) for addr in others)
    purpose = "workstation" if node in STATIONS else "server"
    # Only A has a resolver outside the overlay, exercising both DNS paths.
    req = dict(nodeIP=node, purpose=purpose, peers=peers, clusterDNS="10.96.0.10", vxlanPort=VXLAN)
    run(HOST[node], "python3", "-B", "-c",
        "from tests.network_netns import apply_config; apply_config()", WORKER[node], action, json.dumps(req))


def apply_config():
    network.NS, action, raw = sys.argv[1:]
    network.NET_ROOT = Path("/tmp") / network.NS
    network.NET_GATE = network.NS + "-gw"
    network.NET_DNS = network.NET_ROOT / "resolv.conf"
    network.RESOLV_CONF = (network.NET_ROOT / "upstream",)
    if action == "up":
        network.NET_ROOT.mkdir(exist_ok=True)
        network.network_install(json.loads(raw))
        if network.NS == WORKER[A]:
            network.RESOLV_CONF[0].write_text(f"nameserver {LAN}\n")
    if action == "dns":
        network.RESOLV_CONF[0].write_text(f"nameserver {json.loads(raw)['peers'][1]['internalIP']}\n")
        network.refresh_dns()
        return
    if action == "update":
        network.network_update_peers(json.loads(raw))
        return
    if action == "down":
        # nsenter changes the netns but /sys still shows the container's devices.
        run(None, "mount", "-t", "sysfs", "sysfs", "/sys")
    network.network_main(action != "down")
    if action == "down":
        run(None, "umount", "/sys")


def endpoint(ns, kind, proto=0):
    # A socket keeps the netns where it was created, including after setns back.
    setns = ctypes.CDLL(None, use_errno=True).setns
    with open("/proc/self/ns/net") as original, open("/run/netns/" + ns) as target:
        if setns(target.fileno(), 0):
            raise OSError(ctypes.get_errno(), ns)
        try:
            sock = socket.socket(socket.AF_INET, kind, proto)
            sock.settimeout(0.6)
            return sock
        finally:
            if setns(original.fileno(), 0):
                raise OSError(ctypes.get_errno(), "restore test namespace")


class KernelNetwork(unittest.TestCase):
    def tcp(self, src, dst, port, receiver, expected):
        with endpoint(receiver, socket.SOCK_STREAM) as server, endpoint(src, socket.SOCK_STREAM) as client:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind(("", port))
            server.listen()
            if expected is None:
                with self.assertRaises((TimeoutError, ConnectionRefusedError)):
                    client.connect((dst, port))
                return
            client.connect((dst, port))
            conn, peer = server.accept()
            with conn:
                self.assertEqual(peer[0], expected)
                client.sendall(b"GET /healthz HTTP/1.0\r\n\r\n")
                self.assertEqual(conn.recv(64), b"GET /healthz HTTP/1.0\r\n\r\n")
                reply = b"HTTP/1.0 200 OK\r\n\r\nok"
                conn.sendall(reply)
                self.assertEqual(client.recv(64), reply)

    def udp(self, src, dst, port, receiver, expected):
        with endpoint(receiver, socket.SOCK_DGRAM) as server, endpoint(src, socket.SOCK_DGRAM) as client:
            server.bind((dst if port == 53 else "", port))
            if src == "lan":
                client.bind((B, 0))
            client.sendto(b"probe", (dst, port))
            if expected is None:
                with self.assertRaises(TimeoutError):
                    server.recvfrom(32)
                return
            payload, peer = server.recvfrom(32)
            self.assertEqual((payload, peer[0]), (b"probe", expected))
            server.sendto(b"ok", peer)
            self.assertEqual(client.recvfrom(32), (b"ok", (dst, port)))

    def ping(self, src, dst, allowed=True):
        with endpoint(src, socket.SOCK_RAW, socket.IPPROTO_ICMP) as sock:
            # Single ICMPv4 echo request (id=1, seq=1), including its checksum.
            sock.sendto(bytes.fromhex("0800 f7fd 0001 0001"), (dst, 0))
            if not allowed:
                with self.assertRaises(TimeoutError):
                    sock.recvfrom(64)
                return
            packet, peer = sock.recvfrom(64)
            self.assertEqual((peer[0], packet[20:]), (dst, bytes.fromhex("0000 fffd 0001 0001")))

    def rules(self, node, expected_peers):
        ns = firewall(node)
        table = json.loads(run(ns, "nft", "-j", "list", "table", "ip", network.TABLE))
        peers = next(item["set"] for item in table["nftables"] if item.get("set", {}).get("name") == "peers")
        self.assertCountEqual(peers["elem"], expected_peers)
        cluster_count = sum("rule" in item for item in table["nftables"])
        if node not in STATIONS:
            return cluster_count, None
        host = json.loads(run(HOST[node], "nft", "-j", "list", "table", "ip", network.TABLE))
        edge = next(item["set"] for item in host["nftables"] if item.get("set", {}).get("name") == "peers")
        self.assertCountEqual(edge["elem"], expected_peers)
        return cluster_count, sum("rule" in item for item in host["nftables"])

    def host_state(self, host):
        return (run(host, "sysctl", "-n", "net.ipv4.ip_forward", "net.ipv4.conf.all.forwarding",
                    "net.ipv4.conf.default.forwarding", "net.ipv4.conf.all.accept_local"),
                ip(host, "-4", "route", "show", "default"),
                ip(host, "-4", "rule", "show"),
                run(host, "nft", "list", "table", "ip", "unrelated"),
                run(host, "iptables", "-S", "FORWARD"))

    def pair(self, left, right):
        for src, dst in ((left, right), (right, left)):
            for port in (10250, 4240):
                self.tcp(WORKER[src], dst, port, WORKER[dst], src)
            self.udp(WORKER[src], dst, VXLAN, WORKER[dst], src)
            self.ping(WORKER[src], dst)

        # Real Linux VXLAN devices carry the inner ICMP frames in both directions.
        for local, remote, overlay in ((left, right, "10.9.0.1"), (right, left, "10.9.0.2")):
            ns = WORKER[local]
            ip(ns, "link", "add", "vx", "type", "vxlan", "id", "17", "local", local,
               "remote", remote, "dstport", str(VXLAN), "dev", network.PEER)
            ip(ns, "addr", "add", overlay + "/24", "dev", "vx")
            ip(ns, "link", "set", "vx", "up")
        self.ping(WORKER[left], "10.9.0.2")
        self.ping(WORKER[right], "10.9.0.1")
        self.tcp(WORKER[left], "10.9.0.2", 8080, WORKER[right], "10.9.0.1")
        self.tcp(WORKER[right], "10.9.0.1", 8080, WORKER[left], "10.9.0.2")
        for node in (left, right):
            ip(WORKER[node], "link", "del", "vx")
        print("bidirectional TCP, ICMP and Linux VXLAN with HTTP:", HOST[left], HOST[right])

    def test_dataplane(self):
        if not Path("/.dockerenv").exists() or [p.name for p in Path("/sys/class/net").iterdir()] != ["lo"]:
            self.fail("Run in a disposable Docker container with --network none and unshare -mpnf --mount-proc")
        topology()
        baseline = {ns: self.host_state(ns) for ns in HOST.values()}
        for node in HOST:
            configure(node, "up")
        wa, wb = WORKER[A], WORKER[B]
        self.tcp(wa, B, 4240, wb, None)
        self.tcp(wb, A, 10250, wa, None)
        self.udp(wb, A, VXLAN, wa, None)
        self.ping(wa, B, allowed=False)
        for node in (A, C):
            ns = WORKER[node]
            self.tcp(ns, INTERNAL, 6443, "control", node)
            self.tcp("control", node, 10250, ns, INTERNAL)
            self.udp("control", node, VXLAN, ns, INTERNAL)
            self.ping(ns, INTERNAL)
            self.tcp(ns, LAN, 443, "lan", None)
            for probe in (self.udp, self.tcp):
                probe(ns, LAN, 53, "lan", "192.168.20.11" if node == A else None)
            self.tcp(ns, PUBLIC, 80, "lan", "192.168.20.11" if node == A else "192.168.20.13")

        # Replace the two FORWARD jumps as Docker does after a daemon restart.
        # Traffic outside Docker bridges returns to the original chain.
        for chain in ("DOCKER-FORWARD", "DOCKER-USER"):
            run("a", "iptables", "-N", chain)
            run("a", "iptables", "-I", "FORWARD", "-j", chain)
        run("a", "iptables", "-A", "DOCKER-USER", "-p", "tcp", "--dport", "8181", "-j", "DROP")
        self.tcp(wa, PUBLIC, 8181, "lan", None)
        self.tcp(wa, PUBLIC, 80, "lan", "192.168.20.11")
        self.tcp(wa, INTERNAL, 6443, "control", A)
        for chain in ("DOCKER-USER", "DOCKER-FORWARD"):
            run("a", "iptables", "-D", "FORWARD", "-j", chain)
            if chain == "DOCKER-USER":
                run("a", "iptables", "-D", chain, "-p", "tcp", "--dport", "8181", "-j", "DROP")
            run("a", "iptables", "-X", chain)
        # Refresh only the gateway DNS allowlist and the private resolver.
        for server, old in ((LAN2, LAN), (LAN, LAN2)):
            configure(A, "dns", [server])
            self.assertEqual((Path("/tmp") / wa / "resolv.conf").read_text(), f"nameserver {server}\n")
            for probe in (self.udp, self.tcp):
                probe(wa, server, 53, "lan", "192.168.20.11")
                probe(wa, old, 53, "lan", None)

        # A simulated Docker published port redirects a permitted public
        # destination to a forbidden LAN server in the host namespace.
        run("a", "nft", "add", "table", "ip", "docker_sim")
        run("a", "nft", "add", "chain", "ip", "docker_sim", "published",
            "{ type nat hook prerouting priority dstnat; }")
        run("a", "nft", "add", "rule", "ip", "docker_sim", "published", "iifname", network.LINK,
            "ip", "daddr", PUBLIC, "tcp", "dport", "8080", "counter", "dnat", "to", LAN)
        self.tcp(wa, PUBLIC, 8080, "lan", None)
        self.assertIn("counter packets 1 ", run("a", "nft", "list", "chain", "ip", "docker_sim", "published"))
        run("a", "nft", "delete", "table", "ip", "docker_sim")
        self.tcp(wa, PUBLIC, 8080, "lan", "192.168.20.11")

        counts = {node: [self.rules(node, [CONTROL])] for node in HOST}
        expanded = [f"100.65.0.{i}" for i in range(1, 201)]
        for extra in ([], expanded):
            for node in HOST:
                others = [remote for remote in HOST if remote != node] + extra
                configure(node, "update", others)
                counts[node].append(self.rules(node, [CONTROL, *others]))
        for node, host in HOST.items():
            self.assertEqual(len(set(counts[node])), 1, counts[node])
            hooks = run(host, "iptables", "-S", "FORWARD").splitlines()
            self.assertEqual(hooks[0], "-P FORWARD DROP")
            self.assertEqual(hooks[:-2], baseline[host][-1].splitlines())
            self.assertTrue(all(network.LINK in rule for rule in hooks[-2:]))
            self.assertEqual(self.host_state(host)[:-1], baseline[host][:-1])
            self.assertEqual(Path("/run/netns", WORKER[node] + "-gw").exists(), node in STATIONS)
            print(host, "(cluster, extra host) rules for 1, 4, 204 peers", counts[node])
        for pair in ((A, B), (A, C), (C, D)):
            self.pair(*pair)
        self.tcp(wa, B, 22, wb, None)
        self.tcp(wa, B, 6443, wb, None)
        self.tcp(wa, CONTROL, 6443, "control", None)
        self.udp(wa, B, 4789, wb, None)
        self.udp(wb, A, 53, "a", None)
        # Spoof an otherwise authorized permanent host over the worker link.
        # A packet that escaped host A would pass B's ingress authorization.
        run(wa, "nft", "add", "table", "ip", "spoof")
        run(wa, "nft", "add", "chain", "ip", "spoof", "source",
            "{ type nat hook postrouting priority 90; }")
        run(wa, "nft", "add", "rule", "ip", "spoof", "source", "udp", "dport", str(VXLAN), "snat", "to", CONTROL)
        self.udp(wa, B, VXLAN, wb, None)
        run(wa, "nft", "delete", "table", "ip", "spoof")
        self.udp(wa, B, VXLAN, wb, A)
        # A valid source address arriving from the LAN must not reach the uplink.
        self.udp("lan", network.WAN_IP, VXLAN, wa, None)

        # Drop the route to the overlay. A real server is reachable via LAN.
        ip("a", "route", "del", str(network.TAILNET), "dev", network.TUN)
        self.tcp("a", B, 10250, "lan", "192.168.20.11")
        self.tcp(wa, B, 10250, "lan", None)
        self.tcp(wa, INTERNAL, 6443, "lan", None)
        self.udp(wa, B, VXLAN, "lan", None)
        self.ping(wa, INTERNAL, allowed=False)
        ip("a", "route", "add", str(network.TAILNET), "dev", network.TUN)

        # Recreate from the persisted configuration, including live peer changes.
        configure(A, "down")
        configure(A, "restart")
        self.tcp(wa, B, 10250, wb, A)
        self.assertEqual(self.rules(A, [CONTROL, B, C, D, *expanded]), counts[A][0])
        # Revoke B while a UDP flow in conntrack is already established.
        with endpoint(wb, socket.SOCK_DGRAM) as server, endpoint(wa, socket.SOCK_DGRAM) as client:
            server.bind(("", VXLAN))
            client.connect((B, VXLAN))
            client.send(b"authorized")
            payload, peer = server.recvfrom(32)
            self.assertEqual((payload, peer[0]), (b"authorized", A))
            server.sendto(b"ok", peer)
            self.assertEqual(client.recv(32), b"ok")
            configure(A, "update")
            self.rules(A, [CONTROL])
            client.send(b"revoked")
            with self.assertRaises(TimeoutError):
                server.recvfrom(32)
            server.sendto(b"revoked", peer)
            with self.assertRaises(TimeoutError):
                client.recv(32)

        self.tcp(wa, B, 10250, wb, None)
        self.udp(wb, A, VXLAN, wa, None)
        self.tcp(wa, INTERNAL, 6443, "control", A)
        # Losing the dedicated gateway guard must also close the path while
        # the host still has both scoped FORWARD hooks.
        run(firewall(A), "nft", "delete", "table", "ip", network.TABLE)
        self.udp(wa, LAN, 53, "lan", None)
        self.udp("control", A, VXLAN, wa, None)
        # Without the nft guard the iptables hooks alone must never bypass DROP.
        for node in (B, C):
            run(HOST[node], "nft", "delete", "table", "ip", network.TABLE)
            self.udp(WORKER[node], CONTROL, VXLAN, "control", None)
            self.udp("control", node, VXLAN, WORKER[node], None)
        for node, host in HOST.items():
            configure(node, "down")
            self.assertFalse(Path("/run/netns", WORKER[node]).exists())
            self.assertFalse(Path("/run/netns", WORKER[node] + "-gw").exists())
            self.assertNotIn(network.LINK, ip(host, "link", "show"))
            self.assertNotIn(network.TABLE, run(host, "nft", "list", "tables"))
            self.assertNotIn(network.HOST_IP, ip(host, "addr", "show"))
            self.assertNotIn(network.TRANSIT, ip(host, "route", "show"))
            self.assertEqual(self.host_state(host), baseline[host])


if __name__ == "__main__":
    unittest.main(verbosity=2)
