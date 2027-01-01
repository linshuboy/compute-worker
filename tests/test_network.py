"""Offline worker route, peer matching and firewall contracts. Kernel packet tests live in network_netns.py."""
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
    return dict(purpose="server", nodeIP=WORKER, clusterDNS="10.96.0.10", vxlanPort=PORTS[0], controlPlaneIP=CONTROL, controlPlanePort=6443,
                peers=[dict(internalIP=CONTROL, tailnetIP=REMOTE), dict(internalIP=SECOND, tailnetIP=SECOND)])


class NetworkTest(unittest.TestCase):
    def setUp(self):
        handle = patch.object(network, "table_handle", return_value=None)
        self.handle = handle.start()
        self.addCleanup(handle.stop)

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
                    patch.object(Path, "exists", return_value=False), patch.object(Path, "is_symlink", return_value=False), \
                    patch.object(Path, "read_text", return_value="1"), \
                    patch.object(network, "net_run", side_effect=lambda *args: json.dumps(interfaces if args[-1] == "addr" else [])), \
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
                    patch.object(network, "net_resolvers", return_value=[DNS]), \
                    patch.object(network, "bridge_networks", return_value=[]), patch.object(network, "net_run"):
                network.network_install(dict(request(), vxlanPort=port))
                self.assertIn("/usr/lib/compute-worker/network.py up", network.network_units()[network.NET_UNIT])
                self.assertIn("/usr/lib/compute-worker/network.py down", network.network_units()[network.NET_UNIT])
                self.assertNotIn(directory, network.network_units()[network.NET_UNIT])
                cfg = json.loads((network.NET_ROOT / "network.json").read_text())
                self.assertEqual(cfg["vxlanPort"], port)
                cfg["dns"] = [DNS]
                host = network.network_rules(cfg, ["172.19.0.0/16"])
                self.assertIn(f"udp . {port}", host)
                self.assertNotIn(f"udp . {next(p for p in PORTS if p != port)}", host)
                self.assertIn(f"{CONTROL} : {REMOTE}", host)
                self.assertIn(f"{REMOTE} : {CONTROL}", host)
                self.assertIn("172.19.0.0/16", host)
                self.assertIn(DNS, host)
                self.assertIn(f"dnat to {WORKER}", network.worker_rules(WORKER))

    def test_workstation_has_a_separate_outer_segment_and_peer_policy(self):
        cfg = dict(request(), purpose="workstation", dns=[DNS])
        host = network.host_rules(cfg)
        isolated = network.network_rules(cfg, ["172.19.0.0/16"])
        for policy in (CONTROL, DNS, "172.19.0.0/16", "@reserved_ports", "@probes"):
            self.assertIn(policy, isolated)
            self.assertNotIn(policy, host)
        self.assertIn(network.WAN_IP, host)
        self.assertIn(network.WAN_IP, isolated)
        self.assertIn(network.WAN, isolated)
        self.assertNotIn(network.TUN, isolated)
        self.assertNotIn(network.TRANSIT, host)
        self.assertNotIn(network.MARK, isolated)
        self.assertIn(f"ip saddr != {network.WAN_IP} drop", host)
        self.assertIn(f'ip daddr {network.TAILNET} oifname != "{network.TUN}" drop', host)
        self.assertIn('ip saddr @peers meta l4proto . th dport @services dnat', host)
        self.assertIn(f"snat to {network.WAN_IP}", isolated)
        with self.assertRaises(KeyError):
            network.workstation({})
        with self.assertRaises(RuntimeError):
            network.workstation({"purpose": "unknown"})

    def test_gateway_preflight_reserves_second_subnet(self):
        interfaces = [{"ifname": network.TUN, "addr_info": [{"local": WORKER, "prefixlen": 32}]},
                      {"ifname": "eth0", "addr_info": [{"local": network.HOST_IP, "prefixlen": 30}]}]
        with patch.object(network.shutil, "which", return_value="/mock"), \
                patch.object(Path, "exists", return_value=False), patch.object(Path, "is_symlink", return_value=False), \
                patch.object(Path, "read_text", return_value="1"), \
                patch.object(network, "net_run", side_effect=lambda *args: json.dumps(interfaces if args[-1] == "addr" else [])), \
                patch.object(network, "tailnet_conflicts", return_value=[]), \
                patch.object(network, "net_resolvers", return_value=[DNS]), patch.object(network.socket, "socket"):
            self.assertEqual(network.network_preview(request()), [])
            self.assertEqual(len(network.network_preview(dict(request(), purpose="workstation"))), 1)

    def test_specific_routes_and_addresses_reserve_both_links(self):
        cfg = dict(request(), purpose="workstation")
        routes = [{"dst": "default"}, {"dst": "128.0.0.0/1"}, {"dst": "169.254.0.0/16", "scope": "link"}]
        with patch.object(network, "net_run", side_effect=lambda *args: json.dumps(routes)):
            self.assertEqual(network.link_conflicts(cfg, [], [DNS]), [])
            for address in (network.TRANSIT, network.WAN_IP):
                self.assertTrue(network.link_conflicts(cfg, [], [address]))
                self.assertTrue(network.link_conflicts(dict(cfg, clusterDNS=address), [], [DNS]))
                routes.append({"table": 52, "dst": address})
                self.assertTrue(network.link_conflicts(cfg, [], [DNS]))
                routes.pop()
            routes.append({"dst": "169.254.232.0/24"})
            self.assertEqual(network.link_conflicts(request(), [], [DNS]), [])
            self.assertTrue(network.link_conflicts(cfg, [], [DNS]))

    def test_docker_mapping_and_existing_hooks_block_admission(self):
        mapping = "-A DOCKER ! -i docker0 -p tcp -m tcp --dport 10250 -j DNAT --to-destination 172.18.0.2:80"
        with patch.object(network, "net_run") as run:
            run.return_value = mapping
            self.assertIn("10250", network.firewall_conflicts(request())[0])
            run.return_value = mapping.replace("! -i docker0", "-d 192.0.2.9/32")
            self.assertEqual(network.firewall_conflicts(request()), [])
            run.return_value = "-A FORWARD -i " + network.LINK + " -j RETURN"
            self.assertTrue(network.firewall_conflicts(request()))

    def test_dns_switch_updates_bound_inode_and_scoped_set(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(network, "NET_ROOT", Path(directory)), \
                patch.object(network, "NET_DNS", Path(directory) / "resolv.conf"), patch.object(network, "net_run") as run:
            resolver = Path(directory) / "host-dns"
            resolved = Path(directory) / "resolved"
            resolver.write_text("nameserver 127.0.0.53\nnameserver 100.100.100.100\n")
            resolved.write_text("nameserver 192.168.0.3\n")
            self.handle.return_value = 12
            (network.NET_ROOT / "active-nft").write_text(network.activation_id(12))
            network.write_dns([DNS])
            inode = network.NET_DNS.stat().st_ino
            with patch.object(network, "RESOLV_CONF", (resolver, resolved)):
                network.network_install(dict(request(), purpose="workstation"))
                self.assertIn("PathChanged=" + str(resolver), network.network_units()[network.DNS_PATH])
                network.refresh_dns()
                self.assertIn(network.NET_GATE, run.call_args.args)
                self.assertEqual(network.NET_DNS.read_text(), "nameserver 192.168.0.3\n")
                self.assertIn("192.168.0.3", run.call_args.kwargs["script"])
                resolver.write_text("nameserver 10.1.1.7\n")
                run.side_effect = RuntimeError("nft failure")
                with self.assertRaisesRegex(RuntimeError, "nft failure"):
                    network.refresh_dns()
                self.assertEqual(network.NET_DNS.read_text(), "nameserver 192.168.0.3\n")
                run.side_effect = None
                network.refresh_dns()
                self.assertEqual(network.NET_DNS.stat().st_ino, inode)
                self.assertEqual(network.NET_DNS.read_text(), resolver.read_text())
                self.assertNotIn("192.168.0.3", run.call_args.kwargs["script"])
                resolved.unlink()
                resolver.write_text("nameserver 127.0.0.53\n")
                with self.assertRaisesRegex(RuntimeError, "DNS"):
                    network.refresh_dns()
                self.assertEqual(network.NET_DNS.read_text(), "")
                self.assertEqual(run.call_args.kwargs["script"], "flush set ip compute_worker resolvers\n")

    def test_replaced_nft_table_is_not_modified_or_removed(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(network, "NET_ROOT", Path(directory)), \
                patch.object(network, "net_run") as run:
            self.handle.return_value = 14
            owner = network.NET_ROOT / "active-nft"
            owner.write_text(network.activation_id(13))
            for operation in (network.refresh_dns, lambda: network.network_main(False)):
                with self.assertRaisesRegex(RuntimeError, "替换"):
                    operation()
                self.assertTrue(owner.exists())
            run.assert_not_called()

    def test_failed_start_does_not_take_over_unowned_names(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(network, "NET_ROOT", Path(directory)), \
                patch.object(network, "NET_DNS", Path(directory) / "resolv.conf"), \
                patch.object(network, "net_resolvers", return_value=[DNS]), \
                patch.object(network, "net_run") as run:
            (network.NET_ROOT / "network.json").write_text(json.dumps(request()))
            run.side_effect = ["[]", "[]", "", RuntimeError("occupied")]
            with self.assertRaisesRegex(RuntimeError, "occupied"):
                network.network_main(True)
            network.network_main(False)
            run.assert_called_with("ip", "netns", "add", network.NS)

    def test_recycled_uplink_index_from_an_earlier_boot_does_not_authorize_deletion(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(network, "NET_ROOT", Path(directory)), \
                patch.object(network, "net_run", return_value=json.dumps([dict(ifname=network.LINK, ifindex=7)])) as run:
            owner = network.NET_ROOT / "active-link"
            for identity in ("previous-boot:7", network.activation_id(8)):
                owner.write_text(identity)
                with self.assertRaises(RuntimeError):
                    network.network_main(False)
                self.assertTrue(owner.exists())
            self.assertTrue(all(c.args == ("ip", "-j", "link", "show") for c in run.call_args_list))

    def test_only_approved_uplink_packets_can_cross_docker_drop(self):
        self.assertEqual(len(network.HOOKS), 2)
        for hook in network.HOOKS:
            self.assertEqual(hook[0], "FORWARD")
            self.assertIn(network.NS, hook)
            self.assertIn(network.LINK, hook)
            self.assertIn(f"{network.MARK}/{network.MARK}", hook)
        self.assertEqual(int(network.MARK, 16) ^ int(network.CLEAR, 16), 0xffffffff)

    def test_peer_growth_only_changes_set_members(self):
        cfg = dict(request(), dns=[DNS])
        more = [dict(internalIP=f"100.65.1.{i}", tailnetIP=f"100.65.1.{i}") for i in range(1, 201)]
        small = network.network_rules(cfg, [])
        big = network.network_rules(dict(cfg, peers=cfg["peers"] + more), [])
        self.assertEqual(small.split("flush set")[0], big.split("flush set")[0])
        self.assertIn(more[-1]["tailnetIP"], big)
        self.assertNotIn(more[-1]["tailnetIP"], small)

    def test_offline_worker_does_not_block_control_plane_check(self):
        status = dict(BackendState="Running", Self=dict(TailscaleIPs=[WORKER]),
                      Peer={REMOTE: dict(Online=True, TailscaleIPs=[REMOTE]),
                            SECOND: dict(Online=False, TailscaleIPs=[SECOND])})
        with patch.object(network, "net_run", side_effect=[json.dumps(status), json.dumps([{"dev": network.TUN}])]), \
                patch.object(network.socket, "create_connection"):
            self.assertEqual(network.tailnet_conflicts(request()), [])
        status["Peer"][REMOTE]["Online"] = False
        with patch.object(network, "net_run", return_value=json.dumps(status)), \
                patch.object(network.socket, "create_connection") as connect:
            self.assertTrue(network.tailnet_conflicts(request()))
            connect.assert_not_called()

    def test_runtime_peer_change_is_one_batch_and_preserves_installed_identity(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(network, "NET_ROOT", Path(directory)), \
                patch.object(network, "net_run") as run:
            path = network.NET_ROOT / "network.json"
            path.write_text(json.dumps(request()))
            req = dict(request(), peers=request()["peers"][:1])
            network.network_update_peers(req)
            run.assert_not_called()
            self.assertEqual(json.loads(path.read_text()), req)
            self.handle.return_value = 12
            (network.NET_ROOT / "active-nft").write_text(network.activation_id(12))
            network.network_update_peers(request())
            run.assert_called_once_with("nft", "-f", "-", script=network.peer_elements(network.peer_addresses(request())))
            self.assertEqual(json.loads(path.read_text()), request())
            run.reset_mock()
            for invalid in (dict(req, nodeIP="100.65.0.9"), dict(req, peers=request()["peers"][1:])):
                with self.assertRaises(RuntimeError):
                    network.network_update_peers(invalid)
            run.assert_not_called()
            run.side_effect = RuntimeError("nft failed")
            with self.assertRaisesRegex(RuntimeError, "nft failed"):
                network.network_update_peers(req)
            self.assertEqual(json.loads(path.read_text()), request())
            self.assertFalse(path.with_suffix(".tmp").exists())

    def test_live_gateway_membership_is_narrowed_and_restored_on_failure(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(network, "NET_ROOT", Path(directory)), \
                patch.object(network, "net_run") as run:
            path = network.NET_ROOT / "network.json"
            installed = dict(request(), purpose="workstation")
            path.write_text(json.dumps(installed))
            self.handle.return_value = 12
            (network.NET_ROOT / "active-nft").write_text(network.activation_id(12))
            run.side_effect = ["", "", RuntimeError("host failed"), "", ""]
            new = dict(internalIP="100.64.1.5", tailnetIP="100.64.1.5")
            with self.assertRaisesRegex(RuntimeError, "host failed"):
                network.network_update_peers(dict(installed, peers=[installed["peers"][0], new]))
            calls = run.call_args_list
            self.assertEqual([network.NET_GATE in c.args for c in calls], [False, True, False, True, False])
            self.assertNotIn(SECOND, calls[0].kwargs["script"])
            self.assertNotIn(new["tailnetIP"], calls[0].kwargs["script"])
            self.assertIn(new["tailnetIP"], calls[1].kwargs["script"])
            self.assertIn(SECOND, calls[-1].kwargs["script"])
            self.assertEqual(json.loads(path.read_text()), installed)

    def test_failed_config_replace_restores_kernel_membership(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(network, "NET_ROOT", Path(directory)), \
                patch.object(network, "net_run") as run:
            path = network.NET_ROOT / "network.json"
            path.write_text(json.dumps(request()))
            self.handle.return_value = 12
            (network.NET_ROOT / "active-nft").write_text(network.activation_id(12))
            with patch.object(Path, "replace", side_effect=OSError()), self.assertRaises(OSError):
                network.network_update_peers(dict(request(), peers=request()["peers"][:1]))
            self.assertEqual(run.call_count, 2)
            self.assertNotIn(SECOND, run.call_args_list[0].kwargs["script"])
            self.assertIn(SECOND, run.call_args_list[1].kwargs["script"])
            self.assertEqual(json.loads(path.read_text()), request())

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
