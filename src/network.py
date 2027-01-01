"""Keep the worker's CNI interfaces, host ports and routes out of the user's network namespace."""
import ipaddress
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys

NS = "compute-worker"
LINK = "cw-uplink"
PEER = "cw-node"
GATEWAY = "169.254.231.1"
TRANSIT = "169.254.231.2"
TUN = "tailscale0"
TAILNET = ipaddress.IPv4Network("100.64.0.0/10")
# Exceptions for the exact registered nodes and upstream DNS precede these drops.
PRIVATE = ("0.0.0.0/8", "10.0.0.0/8", str(TAILNET), "127.0.0.0/8", "169.254.0.0/16",
           "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4")
NET_ROOT = Path("/var/lib/cluster-elastic")
NET_UNIT = Path("/etc/systemd/system/cluster-elastic-network.service")
NET_DNS = Path("/etc/netns") / NS / "resolv.conf"


def net_run(*cmd):
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False)
    if result.returncode:
        raise RuntimeError(f"节点网络命令 {cmd[0]} 失败：{result.stderr.strip()[:220]}")
    return result.stdout


def net_resolvers():
    for path in [Path("/run/systemd/resolve/resolv.conf"), Path("/etc/resolv.conf")]:
        if path.exists():
            addresses = [line.split()[1] for line in path.read_text().splitlines()
                         if line.startswith("nameserver ") and "." in line.split()[1]]
            usable = [address for address in addresses if not ipaddress.ip_address(address).is_loopback
                      and ipaddress.ip_address(address) not in TAILNET]
            if usable:
                return usable[:3]
    return []


def peer_addresses(req):
    address = ipaddress.IPv4Address(req["nodeIP"])
    peers = [(str(ipaddress.IPv4Address(p["internalIP"])), str(ipaddress.IPv4Address(p["tailnetIP"])))
             for p in req["peers"]]
    if address not in TAILNET or not peers:
        raise RuntimeError("工作节点与对端必须声明 Tailscale IPv4")
    if (len({p[0] for p in peers}) != len(peers) or len({p[1] for p in peers}) != len(peers)
            or any(ipaddress.IPv4Address(remote) not in TAILNET or str(address) in (local, remote)
                   or (ipaddress.IPv4Address(local) in TAILNET and local != remote) for local, remote in peers)):
        raise RuntimeError("集群节点与 Tailscale 地址必须唯一且一一对应")
    return peers


def tailnet_conflicts(req):
    peers = peer_addresses(req)
    status = json.loads(net_run("tailscale", "status", "--json"))
    if status["BackendState"] != "Running" or req["nodeIP"] not in status["Self"]["TailscaleIPs"]:
        return ["节点地址与已登录的 Tailscale IPv4 不一致"]
    online = {ip for peer in status["Peer"].values() if peer["Online"] for ip in peer["TailscaleIPs"]}
    conflicts = []
    for _, remote in peers:
        if remote not in online:
            conflicts.append(f"集群节点 {remote} 未在 Tailscale 中在线")
        elif json.loads(net_run("ip", "-j", "-4", "route", "get", remote))[0].get("dev") != TUN:
            conflicts.append(f"集群节点 {remote} 未经 Tailscale 路由")
    control = dict(peers).get(req["controlPlaneIP"])
    if not control or req["controlPlanePort"] != 6443:
        conflicts.append("控制面必须使用已登记节点的 6443 端口")
    elif not conflicts:
        try:
            with socket.create_connection((control, 6443), timeout=4, source_address=(req["nodeIP"], 0)):
                pass
        except OSError:
            conflicts.append("远端无法经 Tailscale 连接控制面 API")
    return conflicts


def vxlan_port(req):
    port = req.get("vxlanPort")
    if type(port) is not int or not 1 <= port <= 65535:
        raise RuntimeError("集群 VXLAN 端口无效")
    return port


def transport(port):
    return (("udp", port), ("tcp", 10250), ("tcp", 4240))


def network_preview(req):
    vxlan = vxlan_port(req)
    missing = [name for name in ("ip", "iptables", "systemctl", "tailscale") if not shutil.which(name)]
    if missing:
        return ["缺少 " + "、".join(missing)]
    conflicts = []
    if any(path.exists() for path in (NET_DNS.parent, NET_UNIT, Path("/run/netns") / NS,
                                      Path("/sys/class/net") / LINK, Path("/sys/class/net") / PEER)):
        conflicts.append("节点专用网络名称被占用")
    if Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() != "1":
        conflicts.append("宿主未启用 IPv4 转发")
    interfaces = json.loads(net_run("ip", "-j", "-4", "addr"))
    local = [a for dev in interfaces for a in dev["addr_info"]]
    if not any(dev["ifname"] == TUN and any(a["local"] == req["nodeIP"] for a in dev["addr_info"])
               for dev in interfaces):
        conflicts.append("工作节点必须使用 tailscale0 的本地 IPv4")
    else:
        conflicts.extend(tailnet_conflicts(req))
    if any(ipaddress.ip_network(f"{a['local']}/{a['prefixlen']}", strict=False).overlaps(
            ipaddress.ip_network(f"{GATEWAY}/30", strict=False)) for a in local):
        conflicts.append("专用互联地址段已被占用")
    if not net_resolvers():
        conflicts.append("缺少节点可用的上游 IPv4 DNS")
    for proto, port in transport(vxlan):
        protocol = socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM
        with socket.socket(socket.AF_INET, protocol) as sock:
            try:
                sock.bind((req["nodeIP"], port))
            except OSError:
                conflicts.append(f"节点端口 {port} 已被占用")
    return conflicts


def network_install(req):
    vxlan = vxlan_port(req)
    NET_DNS.parent.mkdir(parents=True)
    resolvers = net_resolvers()
    NET_DNS.write_text("".join(f"nameserver {addr}\n" for addr in resolvers))
    NET_DNS.chmod(0o644)
    (NET_ROOT / "network.json").write_text(json.dumps({
        "nodeIP": req["nodeIP"], "peers": req["peers"], "dns": resolvers, "vxlanPort": vxlan,
    }))
    NET_UNIT.write_text(f"""[Unit]
Description=Linux compute network namespace
Wants=network-online.target
After=network-online.target docker.service tailscaled.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/python3 -I -B /usr/lib/compute-worker/network.py up
ExecStopPost=/usr/bin/python3 -I -B /usr/lib/compute-worker/network.py down
""")
    NET_UNIT.chmod(0o644)


def network_remove(req):
    if NET_UNIT.exists():
        net_run("systemctl", "stop", NET_UNIT.name)
        NET_UNIT.unlink()
    NET_DNS.unlink(missing_ok=True)
    if NET_DNS.parent.is_dir():
        NET_DNS.parent.rmdir()


def bridge_networks():
    bridges = {link["ifname"] for link in json.loads(net_run("ip", "-j", "link", "show", "type", "bridge"))}
    routes = json.loads(net_run("ip", "-j", "-4", "route", "show", "scope", "link"))
    return sorted({str(ipaddress.IPv4Network(route["dst"])) for route in routes
                   if route["dev"] in bridges and route["dst"] != "default"})


def network_rules(address, peers, bridges, dns, vxlan):
    ports = (*transport(vxlan), ("tcp", 6443))
    # The installer inserts at position 1. Early yields have the lowest priority.
    def owned(table, chain, *match):
        return [table, chain, "-m", "comment", "--comment", NS, *match]

    yield owned("filter", "INPUT", "-i", LINK, "-j", "DROP")
    yield owned("filter", "FORWARD", "-o", LINK, "-j", "DROP")
    yield owned("filter", "FORWARD", "-i", LINK, "-j", "DROP")
    yield owned("filter", "FORWARD", "-o", LINK, "!", "-i", TUN, "-m", "conntrack",
                "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT")
    # Only public Internet access may use ordinary host routing. Never leak a
    # missing tunnel route to the LAN, even when a peer has a public InternalIP.
    yield owned("filter", "FORWARD", "-i", LINK, "-s", TRANSIT, "!", "-o", TUN, "-j", "ACCEPT")
    yield owned("nat", "POSTROUTING", "-s", TRANSIT, "!", "-o", TUN, "-j", "MASQUERADE")
    for subnet in sorted(set(PRIVATE).union(bridges, (local for local, _ in peers))):
        yield owned("filter", "FORWARD", "-i", LINK, "-d", subnet, "-j", "DROP")
    yield owned("filter", "FORWARD", "-o", LINK, "!", "-i", TUN, "-s", str(TAILNET), "-j", "DROP")
    for resolver in dns:
        for proto in ("udp", "tcp"):
            yield owned("filter", "FORWARD", "-i", LINK, "-s", TRANSIT, "!", "-o", TUN, "-d", resolver,
                        "-p", proto, "--dport", "53", "-j", "ACCEPT")
    for proto, port in ports:
        yield owned("filter", "FORWARD", "-i", LINK, "-p", proto, "--dport", str(port), "-j", "DROP")

    for local, remote in peers:
        # The agent and kubelet retain native Node InternalIPs. Translate only the
        # transport outside their network namespace, never a desktop route.
        egress = ("-i", LINK, "-o", TUN, "-d", remote)
        ingress = ("-i", TUN, "-o", LINK, "-s", remote, "-d", TRANSIT)
        yield owned("filter", "FORWARD", *ingress, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT")
        for src in (TRANSIT, address):
            yield owned("filter", "FORWARD", *egress, "-s", src, "-m", "conntrack",
                        "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT")
        yield owned("nat", "POSTROUTING", "-o", TUN, "-s", TRANSIT, "-d", remote,
                    "-j", "SNAT", "--to-source", address)
        # Keep host pings local. Only probes initiated by this worker for a
        # registered InternalIP may open a flow. Conntrack reverses both NATs.
        echo = ("-p", "icmp", "--icmp-type", "8/0")
        for src in (TRANSIT, address):
            if local != remote:
                yield owned("nat", "PREROUTING", "-i", LINK, "-s", src, "-d", local, *echo,
                            "-j", "DNAT", "--to-destination", remote)
            yield owned("filter", "FORWARD", *egress, "-s", src, *echo, "-m", "conntrack",
                        "--ctstate", "NEW", "--ctorigdst", local, "-j", "ACCEPT")
        # A forged LAN reply may match the generic Internet return path.
        yield owned("filter", "FORWARD", "-o", LINK, "!", "-i", TUN, "-s", local,
                    "-p", "icmp", "--icmp-type", "0/0", "-j", "DROP")
        for proto, port in ports:
            match = ("-p", proto, "--dport", str(port))
            if local != remote:
                yield owned("nat", "PREROUTING", "-i", LINK, "-d", local, *match,
                            "-j", "DNAT", "--to-destination", remote)
            # Direct TC encapsulation bypasses namespace POSTROUTING; ordinary
            # host traffic and SNATed pod traffic arrive with the transit source.
            for src in (TRANSIT, address):
                yield owned("filter", "FORWARD", *egress, "-s", src, *match, "-j", "ACCEPT")
            if proto == "tcp" and port == 6443:
                continue
            yield owned("nat", "PREROUTING", "-i", TUN, "-s", remote, "-d", address, *match,
                        "-j", "DNAT", "--to-destination", TRANSIT)
            yield owned("filter", "FORWARD", *ingress, *match, "-j", "ACCEPT")
            if local != remote:
                yield owned("nat", "POSTROUTING", "-o", LINK, "-s", remote, "-d", TRANSIT, *match,
                            "-j", "SNAT", "--to-source", local)


def network_main(up):
    if not up:
        if (Path("/sys/class/net") / LINK).exists():
            net_run("ip", "link", "set", LINK, "down")
        recorded = NET_ROOT / "active-rules"
        if recorded.is_file():
            for entry in reversed(recorded.read_text().splitlines()):
                table, *rule = json.loads(entry)
                if subprocess.run(["iptables", "-w", "5", "-t", table, "-C", *rule], capture_output=True).returncode == 0:
                    net_run("iptables", "-w", "5", "-t", table, "-D", *rule)
            recorded.unlink()
        if (Path("/sys/class/net") / LINK).exists():
            net_run("ip", "link", "del", LINK)
        if (Path("/run/netns") / NS).exists():
            net_run("ip", "netns", "del", NS)
        return
    cfg = json.loads((NET_ROOT / "network.json").read_text())
    address = str(ipaddress.IPv4Address(cfg["nodeIP"]))
    peers = peer_addresses(cfg)
    vxlan = vxlan_port(cfg)
    net_run("ip", "netns", "add", NS)
    net_run("ip", "link", "add", LINK, "type", "veth", "peer", "name", PEER, "netns", NS)
    net_run("ip", "address", "add", GATEWAY + "/30", "dev", LINK)
    net_run("sysctl", "-q", "-w", f"net.ipv4.conf.{LINK}.accept_local=1")
    # This isolated link carries only IPv4. Do not expose link-local IPv6 to the host.
    if Path("/proc/sys/net/ipv6/conf").is_dir():
        net_run("sysctl", "-q", "-w", f"net.ipv6.conf.{LINK}.disable_ipv6=1")
    net_run("ip", "link", "set", LINK, "mtu", "1280", "up")
    inner = ("ip", "netns", "exec", NS)
    net_run(*inner, "ip", "link", "set", "lo", "up")
    net_run(*inner, "ip", "link", "set", PEER, "mtu", "1280", "up")
    net_run(*inner, "ip", "address", "add", address + "/32", "dev", PEER)
    net_run(*inner, "ip", "address", "add", TRANSIT + "/30", "dev", PEER, "scope", "link")
    net_run(*inner, "ip", "route", "add", "default", "via", GATEWAY, "src", address)
    net_run(*inner, "sysctl", "-q", "-w", "net.ipv4.ip_forward=1")
    net_run(*inner, "iptables", "-t", "nat", "-A", "PREROUTING", "-i", PEER, "-d", TRANSIT,
            "-j", "DNAT", "--to-destination", address)
    net_run(*inner, "iptables", "-t", "nat", "-A", "POSTROUTING", "-o", PEER, "-j", "SNAT", "--to-source", TRANSIT)
    with (NET_ROOT / "active-rules").open("w") as log:
        for table, *rule in network_rules(address, peers, bridge_networks(), cfg["dns"], vxlan):
            net_run("iptables", "-w", "5", "-t", table, "-I", *rule)
            print(json.dumps([table, *rule]), file=log, flush=True)


if __name__ == "__main__" and sys.argv[1:] in (["up"], ["down"]):
    network_main(sys.argv[1] == "up")
    sys.exit(0)
