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


A, B, CONTROL = "100.64.0.1", "100.64.0.2", "100.64.0.3"
INTERNAL, LAN = "192.0.2.10", "192.168.20.2"
VXLAN = 4790
HOST = {A: "a", B: "b"}
WORKER = {A: "worker-a", B: "worker-b"}


def run(ns, *args):
    prefix = ["nsenter", "--net=/run/netns/" + ns] if ns else []
    return subprocess.run([*prefix, *args], text=True, stdout=subprocess.PIPE, check=True, timeout=30).stdout


def ip(ns, *args):
    return run(ns, "ip", *args)


def link(left, left_if, left_addr, right, right_if, right_addr):
    ip(None, "link", "add", left_if, "netns", left, "type", "veth",
       "peer", "name", right_if, "netns", right)
    for ns, dev, addr in ((left, left_if, left_addr), (right, right_if, right_addr)):
        ip(ns, "addr", "add", addr, "dev", dev)
        ip(ns, "link", "set", dev, "up")


def configure(node, action, others=()):
    # Both hosts share the container's filesystem. Give each its own worker
    # namespace name and state directory while running the production entrypoints.
    peers = [dict(internalIP=INTERNAL, tailnetIP=CONTROL)]
    peers.extend(dict(internalIP=addr, tailnetIP=addr) for addr in others)
    # B has no resolver outside the overlay, exercising an empty resolver set.
    req = dict(nodeIP=node, peers=peers, dns=[LAN] if node == A else [A], vxlanPort=VXLAN)
    run(HOST[node], "python3", "-B", "-c",
        "from tests.network_netns import apply_config; apply_config()", WORKER[node], action, json.dumps(req))


def apply_config():
    network.NS, action, raw = sys.argv[1:]
    network.NET_ROOT = Path("/tmp") / network.NS
    if action == "up":
        network.NET_ROOT.mkdir(exist_ok=True)
        (network.NET_ROOT / "network.json").write_text(raw)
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
            if src == "b":
                client.bind((CONTROL, 0))
            if expected is None:
                with self.assertRaises((TimeoutError, ConnectionRefusedError)):
                    client.connect((dst, port))
                return
            client.connect((dst, port))
            conn, peer = server.accept()
            with conn:
                self.assertEqual(peer[0], expected)
                conn.sendall(b"ok")
                self.assertEqual(client.recv(2), b"ok")

    def udp(self, src, dst, port, receiver, expected):
        with endpoint(receiver, socket.SOCK_DGRAM) as server, endpoint(src, socket.SOCK_DGRAM) as client:
            server.bind(("", port))
            if src == "b":
                client.bind((CONTROL, 0))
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

    def rules(self, ns, expected_peers):
        table = json.loads(run(ns, "nft", "-j", "list", "table", "ip", network.TABLE))
        peers = next(item["set"] for item in table["nftables"] if item.get("set", {}).get("name") == "peers")
        self.assertCountEqual(peers["elem"], expected_peers)
        hooks = run(ns, "iptables", "-S", "FORWARD").splitlines()
        self.assertEqual(hooks[0], "-P FORWARD DROP")
        self.assertEqual(len(hooks[1:]), 2)
        return sum("rule" in item for item in table["nftables"])

    def test_dataplane(self):
        if not Path("/.dockerenv").exists() or [p.name for p in Path("/sys/class/net").iterdir()] != ["lo"]:
            self.fail("Run in a disposable Docker container with --network none and unshare -mpnf --mount-proc")
        for ns in ("a", "b", "lan"):
            ip(None, "netns", "add", ns)
            ip(ns, "link", "set", "lo", "up")
        link("a", network.TUN, A + "/10", "b", network.TUN, B + "/10")
        link("a", "lan0", "192.168.20.1/24", "lan", "eth0", LAN + "/24")
        ip("lan", "route", "add", "default", "via", "192.168.20.1")
        ip("a", "route", "add", "default", "via", LAN)
        ip("b", "addr", "add", CONTROL + "/32", "dev", network.TUN)
        # The LAN can answer both identities if a missing route leaks packets.
        for addr in (CONTROL, INTERNAL, B):
            ip("lan", "addr", "add", addr + "/32", "dev", "lo")
        for host in HOST.values():
            run(host, "sysctl", "-qw", "net.ipv4.ip_forward=1")
            run(host, "iptables", "-P", "FORWARD", "DROP")
        configure(A, "up")
        configure(B, "up", [A])
        wa, wb = WORKER[A], WORKER[B]
        self.tcp(wa, INTERNAL, 6443, "b", A)
        self.tcp("b", A, 10250, wa, INTERNAL)
        self.udp("b", A, VXLAN, wa, INTERNAL)
        self.ping(wa, INTERNAL)
        self.tcp(wa, B, 4240, wb, None)
        self.tcp(wb, A, 10250, wa, None)
        self.udp(wb, A, VXLAN, wa, None)
        self.ping(wa, B, allowed=False)

        counts = [self.rules("a", [CONTROL])]
        expanded = [B] + [f"100.65.0.{i}" for i in range(1, 201)]
        for others in ([B], expanded):
            configure(A, "update", others)
            counts.append(self.rules("a", [CONTROL, *others]))
            for src, dst in ((A, B), (B, A)):
                for port in (10250, 4240):
                    self.tcp(WORKER[src], dst, port, WORKER[dst], src)
                self.udp(WORKER[src], dst, VXLAN, WORKER[dst], src)
                self.ping(WORKER[src], dst)
        self.assertEqual(len(set(counts)), 1, counts)
        print("host nft rules for 1, 2 and 202 peers:", counts)
        self.tcp(wa, B, 22, wb, None)
        self.udp(wa, B, 4789, wb, None)
        self.udp(wb, A, 53, "a", None)
        self.tcp(wa, LAN, 443, "lan", None)
        self.udp(wa, LAN, 53, "lan", "192.168.20.1")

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
        self.udp("lan", network.TRANSIT, VXLAN, wa, None)

        # Exercise the actual Linux VXLAN device and encapsulated ICMP.
        for local, remote, overlay in ((A, B, "10.9.0.1"), (B, A, "10.9.0.2")):
            ns = WORKER[local]
            ip(ns, "link", "add", "vx", "type", "vxlan", "id", "17", "local", local,
               "remote", remote, "dstport", str(VXLAN), "dev", network.PEER)
            ip(ns, "addr", "add", overlay + "/24", "dev", "vx")
            ip(ns, "link", "set", "vx", "up")
        self.ping(wa, "10.9.0.2")
        self.ping(wb, "10.9.0.1")
        for ns in (wa, wb):
            ip(ns, "link", "del", "vx")

        # Drop the route to the overlay. A real server is reachable via LAN.
        ip("a", "route", "del", str(network.TAILNET), "dev", network.TUN)
        self.tcp("a", B, 10250, "lan", "192.168.20.1")
        self.tcp(wa, B, 10250, "lan", None)
        self.tcp(wa, INTERNAL, 6443, "lan", None)
        self.udp(wa, B, VXLAN, "lan", None)
        self.ping(wa, INTERNAL, allowed=False)
        ip("a", "route", "add", str(network.TAILNET), "dev", network.TUN)

        # Recreate from the persisted configuration, including live peer changes.
        configure(A, "down")
        configure(A, "restart")
        self.tcp(wa, B, 10250, wb, A)
        self.assertEqual(self.rules("a", [CONTROL, *expanded]), counts[0])
        configure(A, "update")
        self.rules("a", [CONTROL])
        self.tcp(wa, B, 10250, wb, None)
        self.udp(wb, A, VXLAN, wa, None)
        self.tcp(wa, INTERNAL, 6443, "b", A)
        # Without the nft guard the iptables hooks alone must never bypass DROP.
        run("a", "nft", "delete", "table", "ip", network.TABLE)
        self.udp(wa, LAN, 53, "lan", None)
        self.udp("lan", network.TRANSIT, VXLAN, wa, None)
        for node, host in HOST.items():
            configure(node, "down")
            self.assertFalse(Path("/run/netns", WORKER[node]).exists())
            self.assertNotIn(network.LINK, ip(host, "link", "show"))
            self.assertNotIn(network.TABLE, run(host, "nft", "list", "tables"))
            self.assertEqual(run(host, "iptables", "-S", "FORWARD").strip(), "-P FORWARD DROP")


if __name__ == "__main__":
    unittest.main(verbosity=2)
