"""Keep the worker's CNI interfaces, host ports and routes out of the user's network namespace."""
import fcntl
import ipaddress
import json
from pathlib import Path
import shlex
import shutil
import socket
import subprocess
import sys

NS = "compute-worker"
NET_GATE = "compute-gateway"
WAN = "cw-wan"
HOST_IP = "169.254.232.1"
WAN_IP = "169.254.232.2"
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
NET_UNIT = "cluster-elastic-network.service"
DNS_PATH = "compute-worker-dns.path"
DNS_UNIT = "compute-worker-dns.service"
NET_DNS = NET_ROOT / "resolv.conf"
RESOLV_CONF = (Path("/etc/resolv.conf"), Path("/run/systemd/resolve/resolv.conf"))


def net_run(*cmd, script=None):
    result = subprocess.run(cmd, input=script, capture_output=True, text=True, timeout=20, check=False)
    if result.returncode:
        raise RuntimeError(f"节点网络命令 {cmd[0]} 失败：{result.stderr.strip()[:220]}")
    return result.stdout


def net_resolvers():
    for path in RESOLV_CONF:
        if not path.exists():
            continue
        usable = []
        for line in path.read_text().splitlines():
            fields = line.split()
            if len(fields) < 2 or fields[0] != "nameserver":
                continue
            try:
                address = ipaddress.IPv4Address(fields[1])
            except ipaddress.AddressValueError:
                continue
            if not (address.is_loopback or address.is_unspecified or address.is_multicast or address in TAILNET):
                usable.append(str(address))
        if usable:
            return usable[:3]
    return []


def peer_addresses(req):
    address = ipaddress.IPv4Address(req["nodeIP"])
    peers = [(str(ipaddress.IPv4Address(p["internalIP"])), str(ipaddress.IPv4Address(p["tailnetIP"])))
             for p in req["peers"]]
    if address not in TAILNET or not any(local != remote for local, remote in peers):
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
    for local, remote in peers:
        # Other workers can join later. A live route must still use the tunnel.
        if local == remote and remote not in online:
            continue
        if remote not in online:
            conflicts.append(f"集群节点 {remote} 未在 Tailscale 中在线")
        elif json.loads(net_run("ip", "-j", "-4", "route", "get", remote))[0].get("dev") != TUN:
            conflicts.append(f"集群节点 {remote} 未经 Tailscale 路由")
    control = dict(peers).get(req["controlPlaneIP"])
    if not control or control == req["controlPlaneIP"] or req["controlPlanePort"] != 6443:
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


def link_conflicts(req, interfaces, dns):
    gateways = (GATEWAY, HOST_IP) if workstation(req) else (GATEWAY,)
    segments = [ipaddress.IPv4Network(f"{ip}/30", strict=False) for ip in gateways]
    allocations = [ipaddress.IPv4Network((a["local"], a["prefixlen"]), strict=False)
                   for dev in interfaces for a in dev["addr_info"]]
    routes = json.loads(net_run("ip", "-j", "-4", "route", "show", "table", "all"))
    for route in routes:
        if "dst" not in route or route["dst"] == "default":
            continue
        dst = ipaddress.IPv4Network(route["dst"])
        # Ignore catch-all routes, including the generic IPv4LL on-link route.
        if dst.prefixlen < 16 or (str(dst) == "169.254.0.0/16" and route.get("scope") == "link"):
            continue
        allocations.append(dst)
    reserved = [ip for ip, _ in peer_addresses(req)] + [req["clusterDNS"], *dns]
    allocations.extend(ipaddress.IPv4Network(ip) for ip in reserved)
    return [f"专用互联地址段 {segment} 已被占用" for segment in segments
            if any(segment.overlaps(net) for net in allocations)]


def firewall_conflicts(req):
    conflicts = []
    if table_handle() is not None:
        conflicts.append("节点专用防火墙表已被占用")
    # Docker can publish ports via DNAT without a listening socket.
    for line in net_run("iptables-save").splitlines():
        if not (line.startswith("-A FORWARD ") or line.startswith("-A ") and "-j DNAT " in line):
            continue
        rule = shlex.split(line)
        if rule[1] == "FORWARD" and (LINK in rule or NS in rule):
            conflicts.append("已有工作节点专用转发规则")
            break
        if "--dport" not in rule or "-p" not in rule or "-j DNAT " not in line:
            continue
        if "-i" in rule and rule[rule.index("-i") + 1] != TUN and "!" not in rule:
            continue
        if "-d" in rule:
            destination = ipaddress.IPv4Network(rule[rule.index("-d") + 1])
            if ipaddress.IPv4Address(req["nodeIP"]) not in destination:
                continue
        proto = rule[rule.index("-p") + 1]
        ports = rule[rule.index("--dport") + 1].split(":")
        for transport_type, port in transport(vxlan_port(req)):
            if proto == transport_type and int(ports[0]) <= port <= int(ports[-1]):
                conflicts.append(f"已有端口映射占用 {proto}/{port}")
    return conflicts


def network_preview(req):
    vxlan = vxlan_port(req)
    missing = [name for name in ("ip", "nft", "iptables", "iptables-save", "systemctl", "tailscale")
               if not shutil.which(name)]
    if missing:
        return ["缺少 " + "、".join(missing)]
    conflicts = []
    names = [Path("/etc/netns") / NS, Path("/run/netns") / NS, Path("/sys/class/net") / LINK]
    if workstation(req):
        names.extend([Path("/run/netns") / NET_GATE, Path("/etc/netns") / NET_GATE])
    if any(path.exists() or path.is_symlink() for path in names):
        conflicts.append("节点专用网络名称被占用")
    conflicts.extend(firewall_conflicts(req))
    if Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() != "1":
        conflicts.append("宿主未启用 IPv4 转发")
    interfaces = json.loads(net_run("ip", "-j", "-4", "addr"))
    if not any(dev["ifname"] == TUN and any(a["local"] == req["nodeIP"] for a in dev["addr_info"])
               for dev in interfaces):
        conflicts.append("工作节点必须使用 tailscale0 的本地 IPv4")
    else:
        conflicts.extend(tailnet_conflicts(req))
    dns = net_resolvers()
    conflicts.extend(link_conflicts(req, interfaces, dns))
    if not dns:
        conflicts.append("缺少节点可用的上游 IPv4 DNS")
    for proto, port in transport(vxlan):
        protocol = socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM
        with socket.socket(socket.AF_INET, protocol) as sock:
            try:
                sock.bind((req["nodeIP"], port))
            except OSError:
                conflicts.append(f"节点端口 {port} 已被占用")
    return conflicts


def network_units():
    tool = "/usr/bin/python3 -I -B /usr/lib/compute-worker/network.py"
    return {
        NET_UNIT: f"""[Unit]
Description=Linux compute network namespace
Wants=network-online.target {DNS_PATH}
After=network-online.target docker.service tailscaled.service {DNS_PATH}
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=/usr/bin/python3 -IB /usr/lib/compute-worker/worker.py tunnel
ExecStart={tool} up
ExecStopPost={tool} down
""",
        DNS_PATH: f"""[Unit]
Description=Watch upstream DNS for the compute worker
PartOf={NET_UNIT}
[Path]
PathChanged={RESOLV_CONF[0]}
PathChanged={RESOLV_CONF[1]}
""",
        DNS_UNIT: f"""[Unit]
Description=Refresh compute worker DNS
After={NET_UNIT}
PartOf={NET_UNIT}
[Service]
Type=oneshot
ExecStart={tool} dns
""",
    }


def network_install(req):
    (NET_ROOT / "network.json").write_text(json.dumps({
        "purpose": req["purpose"], "nodeIP": req["nodeIP"], "peers": req["peers"],
        "clusterDNS": req["clusterDNS"], "vxlanPort": vxlan_port(req),
    }))


def network_remove(req):
    # ExecStopPost normally owns teardown. A previous interrupted stop may
    # leave registered resources behind even though systemd reports inactive.
    network_main(False)


def write_dns(addresses):
    # The private mount namespace binds this inode for the life of the runtime.
    NET_DNS.write_text("".join(f"nameserver {addr}\n" for addr in addresses))
    NET_DNS.chmod(0o644)


def refresh_dns():
    with (NET_ROOT / "network.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        active, _ = registered_table()
        if not active:
            return
        cfg = json.loads((NET_ROOT / "network.json").read_text())
        addresses = net_resolvers()
        prefix = ("ip", "netns", "exec", NET_GATE) if workstation(cfg) else ()
        script = f"flush set ip {TABLE} resolvers\n"
        if addresses:
            script += f"add element ip {TABLE} resolvers {{ {', '.join(addresses)} }}\n"
        net_run(*prefix, "nft", "-f", "-", script=script)
        write_dns(addresses)
        if not addresses:
            raise RuntimeError("缺少节点可用的上游 IPv4 DNS")


def bridge_networks():
    bridges = {link["ifname"] for link in json.loads(net_run("ip", "-j", "link", "show", "type", "bridge"))}
    routes = json.loads(net_run("ip", "-j", "-4", "route", "show", "scope", "link"))
    return sorted({str(ipaddress.IPv4Network(route["dst"])) for route in routes
                   if route["dev"] in bridges and route["dst"] != "default"})


TABLE = "compute_worker"
# Only packets approved before Docker's filter may bypass FORWARD DROP.
# Clear our bit after FORWARD without disturbing the host's routing marks.
MARK = "0x20000000"
CLEAR = "0xdfffffff"
HOOKS = [("FORWARD", direction, LINK, "-m", "mark", "--mark", f"{MARK}/{MARK}",
          "-m", "comment", "--comment", NS, "-j", "ACCEPT") for direction in ("-i", "-o")]


def table_handle():
    listing = json.loads(net_run("nft", "-j", "-a", "list", "tables", "ip"))
    return next((item["table"]["handle"] for item in listing["nftables"]
                 if item.get("table", {}).get("name") == TABLE), None)


def registered_table():
    owner = NET_ROOT / "active-nft"
    if not owner.exists():
        return False, None
    identity = owner.read_text()
    if not identity.startswith(activation_id()):
        return False, None
    current = table_handle()
    if current is not None and identity != activation_id(current):
        raise RuntimeError(f"防火墙表 {TABLE} 已被替换，拒绝接管")
    # A lost table still leaves two registered forwarding hooks to remove.
    return True, current


def worker_rules(address):
    # The worker owns both translations on its side of the point-to-point link.
    return f"""create table ip {TABLE}
table ip {TABLE} {{
    chain incoming {{
        type nat hook prerouting priority dstnat - 1;
        iifname "{PEER}" ip daddr {TRANSIT} dnat to {address}
    }}
    chain outgoing {{
        type nat hook postrouting priority srcnat - 1;
        oifname "{PEER}" snat to {TRANSIT}
    }}
}}
"""


def peer_elements(peers):
    # Rewrite both indexes in a single nft transaction, including removals.
    members = {"peers": [remote for _, remote in peers], "probes": [local for local, _ in peers]}
    return "".join(f"flush set ip {TABLE} {name}\nadd element ip {TABLE} {name} {{ {', '.join(items)} }}\n"
                   for name, items in members.items())


def workstation(cfg):
    if cfg["purpose"] not in ("workstation", "server"):
        raise RuntimeError("工作节点网络需要指定用途")
    return cfg["purpose"] == "workstation"


def host_rules(cfg):
    # Keep the original tailnet source through the outer hop. A later
    # ts-postrouting MASQUERADE would hide it from gateway peer validation.
    address = str(ipaddress.IPv4Address(cfg["nodeIP"]))
    ports = ", ".join(f"{proto} . {port}" for proto, port in transport(vxlan_port(cfg)))
    peers = ", ".join(remote for _, remote in peer_addresses(cfg))
    # Only the gateway's translated address may cross the new uplink. Routing
    # decisions happen here, so check the real tunnel before allowing forwarding.
    return f"""create table ip {TABLE}
table ip {TABLE} {{
    set peers {{ type ipv4_addr; elements = {{ {peers} }}; }}
    set services {{ type inet_proto . inet_service; elements = {{ {ports} }}; }}

    chain local_input {{
        type filter hook input priority filter - 1;
        iifname "{LINK}" drop
    }}
    chain forward {{
        type filter hook forward priority filter - 1;
        iifname "{LINK}" ip saddr != {WAN_IP} drop
        iifname "{LINK}" ct direction original ct status dnat drop
        iifname "{LINK}" ip daddr {TAILNET} oifname != "{TUN}" drop
        iifname "{LINK}" oifname "{TUN}" ip daddr != @peers drop
        iifname "{LINK}" meta mark set meta mark | {MARK} accept
        oifname "{LINK}" iifname "{TUN}" ip saddr @peers ip daddr {WAN_IP} ct status dnat,snat meta mark set meta mark | {MARK} accept
        oifname "{LINK}" iifname != "{TUN}" ip saddr != {TAILNET} ip daddr {WAN_IP} ct direction reply ct state established,related meta mark set meta mark | {MARK} accept
        oifname "{LINK}" drop
    }}
    chain clear_mark {{
        type filter hook forward priority filter + 1;
        iifname "{LINK}" meta mark set meta mark & {CLEAR}
        oifname "{LINK}" meta mark set meta mark & {CLEAR}
    }}
    chain incoming {{
        type nat hook prerouting priority dstnat - 1;
        iifname "{TUN}" ip daddr {address} ip saddr @peers meta l4proto . th dport @services dnat to {WAN_IP}
    }}
    chain outgoing {{
        type nat hook postrouting priority srcnat - 1;
        iifname "{TUN}" oifname "{LINK}" ip saddr @peers ip daddr {WAN_IP} snat to ip saddr
        iifname "{LINK}" ip saddr {WAN_IP} oifname "{TUN}" snat to {address}
        iifname "{LINK}" ip saddr {WAN_IP} oifname != "{TUN}" masquerade
    }}
}}
"""


def network_rules(cfg, bridges):
    peers = peer_addresses(cfg)
    address = str(ipaddress.IPv4Address(cfg["nodeIP"]))
    permanent = [(local, remote) for local, remote in peers if local != remote]
    ports = ", ".join(f"{proto} . {port}" for proto, port in transport(vxlan_port(cfg)))
    private = ", ".join((*PRIVATE, *bridges))
    resolvers = (ipaddress.IPv4Address(ip) for ip in cfg["dns"])
    dns = ", ".join(str(ip) for ip in resolvers if ip not in TAILNET)
    dns_elements = f"elements = {{ {dns} }};" if dns else ""
    nodes = ", ".join(local for local, _ in permanent)
    outbound = ", ".join(f"{local} : {remote}" for local, remote in permanent)
    inbound = ", ".join(f"{remote} : {local}" for local, remote in permanent)
    gateway = workstation(cfg)
    outside = WAN if gateway else TUN
    uplink = WAN_IP if gateway else address
    # The gateway has one upstream interface. The host checks the actual
    # tunnel route while the gateway authorizes individual peers.
    tunnel_out = f'oifname "{outside}" ip daddr {TAILNET}'
    tunnel_in = f'iifname "{outside}" ip saddr {TAILNET}'
    ordinary_in = f'ip saddr != {TAILNET}' if gateway else f'iifname != "{TUN}" ip saddr != {TAILNET}'
    deny_tunnel = f'ip daddr {TAILNET}' if gateway else f'oifname "{TUN}"'
    approve = "accept" if gateway else f"meta mark set meta mark | {MARK} accept"
    clear_chain = "" if gateway else f"""    chain clear_mark {{
        type filter hook forward priority filter + 1;
        iifname "{LINK}" meta mark set meta mark & {CLEAR}
        oifname "{LINK}" meta mark set meta mark & {CLEAR}
    }}
"""
    if gateway:
        outgoing = f'iifname "{LINK}" oifname "{WAN}" snat to {WAN_IP}'
    else:
        outgoing = f"""iifname "{LINK}" ip saddr {TRANSIT} oifname "{TUN}" snat to {address}
        iifname "{LINK}" ip saddr {TRANSIT} oifname != "{TUN}" masquerade
        iifname "{TUN}" oifname "{LINK}" ip saddr @peers ip daddr {TRANSIT} snat to ip saddr"""
    # Cilium TC can inject VXLAN after the namespace SNAT hook. Check the
    # uplink itself, including the native node source, before any host ACCEPT.
    return f"""create table ip {TABLE}
table ip {TABLE} {{
    set peers {{ type ipv4_addr; }}
    set probes {{ type ipv4_addr; }}
    set nodes {{ type ipv4_addr; elements = {{ {nodes} }}; }}
    map outbound {{ type ipv4_addr : ipv4_addr; elements = {{ {outbound} }}; }}
    map inbound {{ type ipv4_addr : ipv4_addr; elements = {{ {inbound} }}; }}
    set services {{ type inet_proto . inet_service; elements = {{ {ports} }}; }}
    set reserved_ports {{ type inet_proto . inet_service; elements = {{ {ports}, tcp . 6443 }}; }}
    set blocked {{ type ipv4_addr; flags interval; auto-merge; elements = {{ {private} }}; }}
    set resolvers {{ type ipv4_addr; {dns_elements} }}

    chain local_input {{
        type filter hook input priority filter - 1;
        iifname "{LINK}" drop
    }}
    chain forward {{
        type filter hook forward priority filter - 1;
        iifname "{LINK}" goto from_worker
        oifname "{LINK}" goto to_worker
    }}
    chain from_worker {{
        {tunnel_out} ip saddr {{ {TRANSIT}, {address} }} ip daddr @peers goto cluster
        {deny_tunnel} drop
        ip saddr != {TRANSIT} drop
        meta l4proto . th dport @reserved_ports drop
        ip daddr @nodes drop
        ip daddr @resolvers meta l4proto {{ tcp, udp }} th dport 53 goto permit
        ip daddr != @blocked goto permit
        drop
    }}
    chain cluster {{
        ct direction reply ct state established,related goto permit
        meta l4proto . th dport @services goto permit
        ct original ip daddr @nodes tcp dport 6443 goto permit
        ct original ip daddr @probes icmp type echo-request icmp code 0 goto permit
        drop
    }}
    chain to_worker {{
        ip daddr != {TRANSIT} drop
        {tunnel_in} ip saddr @peers ct direction reply ct state established,related goto permit
        {tunnel_in} ip saddr @peers ct original ip daddr {uplink} ct status dnat meta l4proto . th dport @services goto permit
        {ordinary_in} ip saddr != @nodes ct direction reply ct state established,related goto permit
        drop
    }}
    chain permit {{
        {approve}
    }}
{clear_chain}    chain prerouting {{
        type nat hook prerouting priority dstnat - 1;
        iifname "{LINK}" meta l4proto . th dport @reserved_ports dnat to ip daddr map @outbound
        iifname "{LINK}" icmp type echo-request icmp code 0 dnat to ip daddr map @outbound
        {tunnel_in} ip daddr {uplink} ip saddr @peers meta l4proto . th dport @services dnat to {TRANSIT}
    }}
    chain postrouting {{
        type nat hook postrouting priority srcnat - 1;
        {tunnel_in} oifname "{LINK}" ip daddr {TRANSIT} snat to ip saddr map @inbound
        {outgoing}
    }}
}}
""" + peer_elements(peers)


def activation_id(identity=""):
    # Network resources vanish across boots. State under /var/lib survives.
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip() + ":" + str(identity)


def claim_namespace(name):
    mount = Path("/run/netns") / name
    (NET_ROOT / f"active-{name}").write_text(activation_id(mount.stat().st_ino))


def create_namespace(name):
    net_run("ip", "netns", "add", name)
    try:
        claim_namespace(name)
    except OSError:
        net_run("ip", "netns", "del", name)
        raise


def remove_namespace(name):
    owner = NET_ROOT / f"active-{name}"
    mount = Path("/run/netns") / name
    if owner.exists():
        if mount.exists():
            if activation_id(mount.stat().st_ino) != owner.read_text():
                raise RuntimeError(f"命名空间 {name} 已被替换，拒绝清理")
            net_run("ip", "netns", "del", name)
        owner.unlink()


def create_uplink(peer, target):
    net_run("ip", "link", "add", LINK, "type", "veth", "peer", "name", peer, "netns", target)
    try:
        index = json.loads(net_run("ip", "-j", "link", "show", "dev", LINK))[0]["ifindex"]
        (NET_ROOT / "active-link").write_text(activation_id(index))
    except (OSError, RuntimeError):
        net_run("ip", "link", "del", LINK)
        raise


def gateway_create():
    create_namespace(NET_GATE)
    outer = ("ip", "netns", "exec", NET_GATE)
    net_run(*outer, "sysctl", "-q", "-w", "net.ipv4.ip_forward=1")
    if Path("/proc/sys/net/ipv6/conf").is_dir():
        net_run(*outer, "sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1")
    net_run(*outer, "ip", "link", "set", "lo", "up")


def gateway_activate(cfg):
    # The private veth stays down until both namespaces enforce their rules.
    inner = ("ip", "-n", NET_GATE)
    net_run(*inner, "address", "replace", GATEWAY + "/30", "dev", LINK)
    address = str(ipaddress.IPv4Address(cfg["nodeIP"]))
    create_uplink(WAN, NET_GATE)
    net_run("ip", "address", "add", HOST_IP + "/30", "dev", LINK)
    if Path("/proc/sys/net/ipv6/conf").is_dir():
        net_run("sysctl", "-q", "-w", f"net.ipv6.conf.{LINK}.disable_ipv6=1")
    net_run(*inner, "address", "add", WAN_IP + "/30", "dev", WAN)
    net_run(*inner, "link", "set", WAN, "mtu", "1280", "up")
    net_run(*inner, "route", "add", "default", "via", HOST_IP, "dev", WAN)
    # Both ends stay isolated until the gateway, the host guard and Docker's
    # scoped hooks are installed. No user traffic can cross a partial setup.
    net_run("ip", "netns", "exec", NET_GATE, "nft", "-f", "-", script=network_rules(cfg, bridge_networks()))
    host_activate(host_rules(cfg))
    net_run("ip", "link", "set", LINK, "mtu", "1280", "up")
    net_run(*inner, "link", "set", LINK, "mtu", "1280", "up")
    net_run(*inner, "route", "replace", address + "/32", "dev", LINK)


def network_activate(cfg):
    address = str(ipaddress.IPv4Address(cfg["nodeIP"]))
    net_run("ip", "netns", "exec", NS, "nft", "-f", "-", script=worker_rules(address))
    if workstation(cfg):
        gateway_activate(cfg)
    else:
        host_activate(network_rules(cfg, bridge_networks()))
        net_run("ip", "link", "set", LINK, "mtu", "1280", "up")


def host_activate(rules):
    net_run("nft", "-f", "-", script=rules)
    handle = table_handle()
    if handle is None:
        raise RuntimeError("专用防火墙表未创建")
    try:
        (NET_ROOT / "active-nft").write_text(activation_id(handle))
    except OSError:
        net_run("nft", "delete", "table", "ip", "handle", str(handle))
        raise
    for hook in HOOKS:
        net_run("iptables", "-w", "5", "-A", *hook)


def network_update_peers(req):
    # Synchronize the systemd network lifecycle with live membership changes.
    with (NET_ROOT / "network.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        update_membership(req)


def update_membership(req):
    # worker.py verifies the installed cluster and stable device identity first.
    path = NET_ROOT / "network.json"
    cfg = json.loads(path.read_text())
    current = peer_addresses(cfg)
    peers = peer_addresses(req)
    gateway = workstation(cfg)
    if req["nodeIP"] != cfg["nodeIP"] or {p for p in current if p[0] != p[1]} != {p for p in peers if p[0] != p[1]}:
        raise RuntimeError("更新对端仅允许变更已登记的外部工作节点")
    cfg["peers"] = [{"internalIP": local, "tailnetIP": remote} for local, remote in peers]
    staged = path.with_suffix(".tmp")
    try:
        staged.write_text(json.dumps(cfg))
        active, _ = registered_table()
        if active:
            apply_membership(gateway, peers, current)
        try:
            staged.replace(path)
        except OSError:
            if active:
                apply_membership(gateway, current, peers)
            raise
    finally:
        staged.unlink(missing_ok=True)


def host_elements(peers):
    members = ", ".join(remote for _, remote in peers)
    return f"flush set ip {TABLE} peers\nadd element ip {TABLE} peers {{ {members} }}\n"


def apply_membership(gateway, peers, current):
    if not gateway:
        net_run("nft", "-f", "-", script=peer_elements(peers))
        return
    # A packet must pass both namespaces. Narrow the host first and only grant
    # new identities after the gateway has committed its complete policy.
    retained = sorted(set(current).intersection(peers))
    net_run("nft", "-f", "-", script=host_elements(retained))
    outer = ("ip", "netns", "exec", NET_GATE, "nft", "-f", "-")
    try:
        net_run(*outer, script=peer_elements(peers))
        try:
            net_run("nft", "-f", "-", script=host_elements(peers))
        except RuntimeError:
            net_run(*outer, script=peer_elements(current))
            raise
    except RuntimeError:
        net_run("nft", "-f", "-", script=host_elements(current))
        raise


def network_main(up):
    with (NET_ROOT / "network.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        configure_network(up)


def configure_network(up):
    if not up:
        active, handle = registered_table()
        link = NET_ROOT / "active-link"
        if link.exists():
            devices = json.loads(net_run("ip", "-j", "link", "show"))
            current = next((dev["ifindex"] for dev in devices if dev["ifname"] == LINK), None)
            if current is not None:
                if activation_id(current) != link.read_text():
                    raise RuntimeError(f"专用网络接口 {LINK} 已被替换，拒绝清理")
                net_run("ip", "link", "del", LINK)
            link.unlink()
        if active:
            for hook in HOOKS:
                if subprocess.run(["iptables", "-w", "5", "-C", *hook], capture_output=True).returncode == 0:
                    net_run("iptables", "-w", "5", "-D", *hook)
            if handle is not None:
                net_run("nft", "delete", "table", "ip", "handle", str(handle))
            (NET_ROOT / "active-nft").unlink()
        remove_namespace(NET_GATE)
        remove_namespace(NS)
        return
    cfg = json.loads((NET_ROOT / "network.json").read_text())
    address = str(ipaddress.IPv4Address(cfg["nodeIP"]))
    cfg["dns"] = net_resolvers()
    interfaces = json.loads(net_run("ip", "-j", "-4", "addr"))
    conflicts = link_conflicts(cfg, interfaces, cfg["dns"]) + firewall_conflicts(cfg)
    if conflicts:
        raise RuntimeError("；".join(conflicts))
    write_dns(cfg["dns"])
    create_namespace(NS)
    if workstation(cfg):
        gateway_create()
        net_run("ip", "-n", NET_GATE, "link", "add", LINK, "type", "veth", "peer", "name", PEER, "netns", NS)
    else:
        create_uplink(PEER, NS)
        net_run("ip", "address", "add", GATEWAY + "/30", "dev", LINK)
        net_run("sysctl", "-q", "-w", f"net.ipv4.conf.{LINK}.accept_local=1")
        # This isolated link carries only IPv4. Do not expose link-local IPv6 to the host.
        if Path("/proc/sys/net/ipv6/conf").is_dir():
            net_run("sysctl", "-q", "-w", f"net.ipv6.conf.{LINK}.disable_ipv6=1")
    inner = ("ip", "netns", "exec", NS)
    net_run(*inner, "ip", "link", "set", "lo", "up")
    net_run(*inner, "ip", "link", "set", PEER, "mtu", "1280", "up")
    net_run(*inner, "ip", "address", "add", address + "/32", "dev", PEER)
    net_run(*inner, "ip", "address", "add", TRANSIT + "/30", "dev", PEER, "scope", "link")
    net_run(*inner, "ip", "route", "add", "default", "via", GATEWAY, "src", address)
    net_run(*inner, "sysctl", "-q", "-w", "net.ipv4.ip_forward=1")
    network_activate(cfg)


if __name__ == "__main__":
    if sys.argv[1:] == ["dns"]:
        refresh_dns()
    elif sys.argv[1:] in (["up"], ["down"]):
        network_main(sys.argv[1] == "up")
    else:
        sys.exit("需要指定网络操作 up、down 或 dns")
