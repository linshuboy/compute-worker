"""Offline worker route, peer matching and firewall contracts. Never run iptables."""
import ipaddress
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import network


WORKER = "100.64.0.1"
CONTROL = "192.0.2.10"
REMOTE = "100.64.0.2"
SECOND = "100.64.0.3"
DNS = "192.168.0.1"
PORTS = (4789, 4790)


def request():
    return dict(nodeIP=WORKER, vxlanPort=PORTS[0], controlPlaneIP=CONTROL, controlPlanePort=6443,
                peers=[dict(internalIP=CONTROL, tailnetIP=REMOTE), dict(internalIP=SECOND, tailnetIP=SECOND)])


def verdict(rules, chain, **packet):
    # Match the generated IPv4 subset in final iptables -I order.
    for item in reversed(rules):
        if item[1] != chain:
            continue
        rule = iter(item[6:])
        invert = False
        for key in rule:
            if key == "!":
                invert = True
                continue
            value = next(rule)
            if key == "-j":
                return item[-1]
            if key == "-m":
                continue
            arg = packet.get(key, "")
            if key in ("-s", "-d"):
                matches = ipaddress.ip_address(arg) in ipaddress.ip_network(value)
            elif key == "--ctstate":
                matches = arg in value.split(",")
            else:
                matches = arg == value
            if matches == invert:
                break
            invert = False
    return None


class NetworkTest(unittest.TestCase):
    def setUp(self):
        peers = network.peer_addresses(request())
        self.rules = list(network.network_rules(WORKER, peers, ["172.19.0.0/16"], [DNS], request()["vxlanPort"]))

    def packet(self, chain, src, dst, proto, port, incoming, outgoing, state="NEW"):
        return verdict(self.rules, chain, **{"-i": incoming, "-o": outgoing, "-s": src, "-d": dst,
                                            "-p": proto, "--dport": str(port), "--ctstate": state})

    def test_vxlan_port_must_be_a_nonzero_integer(self):
        for port in (None, False, True, -1, 0, 65536, "4789", 1.2):
            with self.subTest(port=port), self.assertRaisesRegex(RuntimeError, "VXLAN"):
                network.network_preview(dict(request(), vxlanPort=port))
        with self.assertRaisesRegex(RuntimeError, "VXLAN"):
            network.network_preview({})

    def test_preflight_probes_the_selected_udp_port(self):
        interfaces = [{"ifname": network.TUN, "addr_info": [{"local": WORKER, "prefixlen": 32}]}]
        for port in PORTS:
            with self.subTest(port=port), patch.object(network.shutil, "which", return_value="/mock"), \
                    patch.object(Path, "exists", return_value=False), patch.object(Path, "read_text", return_value="1"), \
                    patch.object(network, "net_run", return_value=json.dumps(interfaces)), \
                    patch.object(network, "tailnet_conflicts", return_value=[]), \
                    patch.object(network, "net_resolvers", return_value=[DNS]), patch.object(network.socket, "socket") as sock:
                bind = sock.return_value.__enter__.return_value.bind
                bind.side_effect = [OSError(), None, None]
                self.assertEqual(network.network_preview(dict(request(), vxlanPort=port)), [f"节点端口 {port} 已被占用"])
                self.assertEqual(sock.call_args_list[0].args, (network.socket.AF_INET, network.socket.SOCK_DGRAM))
                self.assertEqual(bind.call_args_list[0].args, ((WORKER, port),))

    def test_both_cluster_ports_persist_and_only_the_selected_port_is_forwarded(self):
        for port in PORTS:
            with self.subTest(port=port), tempfile.TemporaryDirectory() as directory, \
                    patch.object(network, "NET_ROOT", Path(directory)), \
                    patch.object(network, "NET_DNS", Path(directory) / "dns" / "resolv.conf"), \
                    patch.object(network, "NET_UNIT", Path(directory) / "network.service"), \
                    patch.object(network, "net_resolvers", return_value=[DNS]), \
                    patch.object(network, "bridge_networks", return_value=[]), patch.object(network, "net_run"):
                network.network_install(dict(request(), vxlanPort=port))
                self.assertIn("/usr/lib/compute-worker/network.py up", network.NET_UNIT.read_text())
                self.assertIn("/usr/lib/compute-worker/network.py down", network.NET_UNIT.read_text())
                self.assertNotIn(directory, network.NET_UNIT.read_text())
                cfg = json.loads((network.NET_ROOT / "network.json").read_text())
                self.assertEqual(cfg["vxlanPort"], port)
                network.network_main(True)
                self.rules = [json.loads(line) for line in (network.NET_ROOT / "active-rules").read_text().splitlines()]
                for candidate in PORTS:
                    passed = candidate == port
                    self.assertEqual(self.packet("PREROUTING", REMOTE, WORKER, "udp", candidate, network.TUN, None),
                                     network.TRANSIT if passed else None)
                    self.assertEqual(self.packet("FORWARD", REMOTE, network.TRANSIT, "udp", candidate, network.TUN, network.LINK),
                                     "ACCEPT" if passed else "DROP")
                    self.assertEqual(self.packet("PREROUTING", network.TRANSIT, CONTROL, "udp", candidate, network.LINK, None),
                                     REMOTE if passed else None)
                    self.assertEqual(self.packet("FORWARD", WORKER, REMOTE, "udp", candidate, network.LINK, network.TUN),
                                     "ACCEPT" if passed else "DROP")
                    self.assertEqual(self.packet("FORWARD", WORKER, REMOTE, "udp", candidate, network.LINK, "eth0"), "DROP")

    def test_only_worker_rules_are_owned(self):
        for rule in self.rules:
            self.assertEqual(rule[2:6], ["-m", "comment", "--comment", network.NS])
            self.assertTrue(network.LINK in rule or network.TRANSIT in rule)

    def test_overlay_only_ingress_and_address_restoration(self):
        for proto, port in network.transport(request()["vxlanPort"]):
            for src in [REMOTE, SECOND]:
                self.assertEqual(self.packet("PREROUTING", src, WORKER, proto, port, network.TUN, None), network.TRANSIT)
                self.assertEqual(self.packet("FORWARD", src, network.TRANSIT, proto, port, network.TUN, network.LINK), "ACCEPT")
            self.assertEqual(self.packet("POSTROUTING", REMOTE, network.TRANSIT, proto, port, network.TUN, network.LINK), CONTROL)
            self.assertIsNone(self.packet("PREROUTING", REMOTE, WORKER, proto, port, "eth0", None))
            self.assertIsNone(self.packet("PREROUTING", CONTROL, WORKER, proto, port, "eth0", None))
            self.assertIsNone(self.packet("PREROUTING", "100.64.0.99", WORKER, proto, port, network.TUN, None))
        self.assertIsNone(self.packet("PREROUTING", REMOTE, WORKER, "tcp", 6443, network.TUN, None))

    def test_tunnel_and_api_dnat_never_fall_back_to_lan(self):
        for proto, port in (*network.transport(request()["vxlanPort"]), ("tcp", "6443")):
            for src in (WORKER, network.TRANSIT):
                self.assertEqual(self.packet("PREROUTING", src, CONTROL, proto, port, network.LINK, None), REMOTE)
                for dst in (REMOTE, SECOND):
                    self.assertEqual(self.packet("FORWARD", src, dst, proto, port, network.LINK, network.TUN), "ACCEPT")
                    self.assertEqual(self.packet("FORWARD", src, dst, proto, port, network.LINK, "eth0"), "DROP")
                self.assertEqual(self.packet("FORWARD", src, CONTROL, proto, port, network.LINK, "eth0"), "DROP")
        self.assertEqual(self.packet("POSTROUTING", network.TRANSIT, REMOTE, "tcp", 6443, network.LINK, network.TUN), WORKER)
        self.assertEqual(self.packet("FORWARD", network.TRANSIT, REMOTE, "tcp", 39999, network.LINK, network.TUN, "ESTABLISHED"), "ACCEPT")

    def ping(self, chain, src, dst, incoming, outgoing, kind="8/0", state="NEW", original=None):
        return verdict(self.rules, chain, **{"-i": incoming, "-o": outgoing, "-s": src, "-d": dst,
                                             "-p": "icmp", "--icmp-type": kind, "--ctstate": state,
                                             "--ctorigdst": original or dst})

    def test_worker_ping_uses_the_permanent_peer_and_existing_reply_path(self):
        link, tun, transit = network.LINK, network.TUN, network.TRANSIT
        for local, remote in ((CONTROL, REMOTE), (SECOND, SECOND)):
            for src in (transit, WORKER):
                with self.subTest(local=local, src=src):
                    translated = self.ping("PREROUTING", src, local, link, None)
                    self.assertEqual(translated, remote if local != remote else None)
                    self.assertEqual(self.ping("FORWARD", src, remote, link, tun, original=local), "ACCEPT")
                    self.assertEqual(self.ping("FORWARD", src, remote, link, "eth0", original=local), "DROP")
                    self.assertEqual(self.ping("FORWARD", src, local, link, "eth0"), "DROP")
            self.assertEqual(self.ping("POSTROUTING", transit, remote, link, tun), WORKER)
            self.assertEqual(self.ping("FORWARD", remote, transit, tun, link, "0/0", "ESTABLISHED"), "ACCEPT")
            self.assertEqual(self.ping("FORWARD", remote, transit, tun, link, "0/0"), "DROP")
            self.assertEqual(self.ping("FORWARD", local, transit, "eth0", link, "0/0", "ESTABLISHED"), "DROP")
            self.assertEqual(self.ping("FORWARD", remote, transit, "eth0", link, "0/0", "ESTABLISHED"), "DROP")

    def test_ping_rejects_unmapped_targets_wrong_sources_and_other_types(self):
        link, tun, transit = network.LINK, network.TUN, network.TRANSIT
        for kind in ("8/1", "0/0", "3/0", "13/0"):
            self.assertIsNone(self.ping("PREROUTING", transit, CONTROL, link, None, kind))
            self.assertEqual(self.ping("FORWARD", transit, REMOTE, link, tun, kind, original=CONTROL), "DROP")
        for src in ("10.0.0.1", SECOND):
            self.assertIsNone(self.ping("PREROUTING", src, CONTROL, link, None))
            self.assertEqual(self.ping("FORWARD", src, REMOTE, link, tun, original=CONTROL), "DROP")
        self.assertIsNone(self.ping("PREROUTING", transit, "192.168.0.8", link, None))
        self.assertEqual(self.ping("FORWARD", transit, "192.168.0.8", link, "eth0"), "DROP")
        self.assertEqual(self.ping("FORWARD", transit, "100.64.0.99", link, tun, original=CONTROL), "DROP")
        self.assertEqual(self.ping("FORWARD", transit, REMOTE, link, tun), "DROP")
        self.assertEqual(self.ping("FORWARD", transit, SECOND, link, tun, original=CONTROL), "DROP")

    def test_peer_ping_to_the_host_is_never_redirected(self):
        for peer in (REMOTE, SECOND):
            self.assertIsNone(self.ping("PREROUTING", peer, WORKER, network.TUN, None))
            self.assertIsNone(self.ping("PREROUTING", peer, WORKER, "eth0", None))
            self.assertIsNone(self.ping("PREROUTING", peer, CONTROL, "eth0", None))
            self.assertEqual(self.ping("FORWARD", peer, network.TRANSIT, network.TUN, network.LINK), "DROP")

    def test_internet_dns_and_private_networks(self):
        for proto in ["udp", "tcp"]:
            self.assertEqual(self.packet("FORWARD", network.TRANSIT, DNS, proto, 53, network.LINK, "eth0"), "ACCEPT")
        for dst in ["192.168.0.5", "172.19.0.5", "10.3.1.17", "100.64.0.99", DNS, network.GATEWAY]:
            self.assertEqual(self.packet("FORWARD", network.TRANSIT, dst, "tcp", 443, network.LINK, "eth0"), "DROP")
        self.assertEqual(self.packet("INPUT", network.TRANSIT, WORKER, "tcp", 22, network.LINK, None), "DROP")
        self.assertEqual(self.packet("FORWARD", network.TRANSIT, "1.1.1.1", "tcp", 443, network.LINK, "eth0"), "ACCEPT")
        self.assertEqual(self.packet("FORWARD", network.TRANSIT, "1.1.1.1", "tcp", 443, network.LINK, network.TUN), "DROP")
        self.assertEqual(self.packet("FORWARD", "10.2.0.15", "1.1.1.1", "tcp", 443, network.LINK, "eth0"), "DROP")

    def test_preflight_maps_only_authenticated_online_peers(self):
        status = dict(BackendState="Running", Self=dict(TailscaleIPs=[WORKER]),
                      Peer={ip: dict(Online=True, TailscaleIPs=[ip]) for ip in [REMOTE, SECOND]})
        with patch.object(network, "net_run", side_effect=[json.dumps(status), '[{"dev":"tailscale0"}]', '[{"dev":"tailscale0"}]']), \
                patch.object(network.socket, "create_connection") as connect:
            self.assertEqual(network.tailnet_conflicts(request()), [])
            connect.assert_called_once_with((REMOTE, 6443), timeout=4, source_address=(WORKER, 0))
        with patch.object(network, "net_run", side_effect=[json.dumps(status), '[{"dev":"eth0"}]', '[{"dev":"tailscale0"}]']), \
                patch.object(network.socket, "create_connection") as connect:
            self.assertTrue(network.tailnet_conflicts(request()))
            connect.assert_not_called()
        with self.assertRaises(RuntimeError):
            network.peer_addresses(dict(request(), nodeIP="192.0.2.100"))
        with self.assertRaises(RuntimeError):
            network.peer_addresses(dict(request(), peers=[dict(internalIP=CONTROL, tailnetIP=CONTROL)]))
        with self.assertRaises(RuntimeError):
            network.peer_addresses(dict(request(), peers=request()["peers"] * 2))

    def test_bridge_subnets_exclude_physical_or_overlay_routes(self):
        with patch.object(network, "net_run", side_effect=[
            json.dumps([{"ifname": "private-bridge"}]),
            json.dumps([{"dev": "private-bridge", "dst": "172.19.0.0/16"},
                        {"dev": "eth0", "dst": "192.0.2.0/24"}, {"dev": "tailscale0", "dst": "100.64.0.0/10"}]),
        ]):
            self.assertEqual(network.bridge_networks(), ["172.19.0.0/16"])


if __name__ == "__main__":
    unittest.main()
