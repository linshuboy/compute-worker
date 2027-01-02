# compute-worker

A small Debian package for enrolling a Linux server or workstation as an external Kubernetes worker over Tailscale. The same package handles both roles. It installs three Python modules and a command, with no cluster credentials or bundled container runtime.

## Scope

- Debian or Ubuntu on Linux amd64, systemd, cgroup v2 with swap accounting, IPv4 forwarding already enabled and an active tailscale0 interface.
- The cluster must have compatible Cilium VXLAN networking, reachable Tailscale peers on the permanent nodes, a working bootstrap and certificate approval flow, and access controls for external workers. This tool does not configure the control plane.
- Optional NVIDIA GPU support requires a working host driver, NVML, the NVIDIA CDI hook and a device plugin in the cluster.
- Use trusted nodes and a trusted cluster. Enrollment runs as root, creates systemd units, dedicated veth links and private nftables tables with two marked iptables forwarding hooks, and shares the kernel with the host. Separate network and mount namespaces do not provide a virtual machine security boundary.

## Install and verify

Download the Debian package and SHA256SUMS from the [release](https://github.com/linshuboy/compute-worker/releases). Verify the artifact before installation. No daemon starts until enrollment.

```sh
sha256sum -c SHA256SUMS
gh attestation verify compute-worker_2027.1.20_amd64.deb --repo linshuboy/compute-worker
sudo dpkg -i compute-worker_2027.1.20_amd64.deb
```

Use the standard input of `sudo -n /usr/sbin/compute-worker` from a trusted provisioning client. Each invocation accepts one JSON object. Successful calls print one JSON document, errors go to stderr with a nonzero exit code. Diagnostics and previews are in Chinese. Keep bootstrap credentials out of shell arguments, logs and source control.

| Field | Meaning |
|---|---|
| action | preview, install, previewRemove or remove |
| clusterID | Stable cluster identity such as the kube-system namespace UID |
| nodeId, nodeIP, nodeName | Local Tailscale device ID, Tailscale IPv4 and Kubernetes node name |
| purpose | Required for preview and install. Use workstation or server |
| peers | Array of internalIP and tailnetIP pairs. Permanent nodes keep their LAN address. Each other enrolled worker uses its Tailscale IPv4 for both fields |
| controlPlaneIP, controlPlanePort | Registered control plane internal address and port 6443 |
| clusterDNS, clusterDomain, vxlanPort | Actual Kubernetes DNS and Cilium configuration |
| cpu, memoryMiB, gpu | Integers for CPU and memory (zero means unlimited) and a boolean GPU switch |
| bootstrapKubeconfig | Install only. A JSON-encoded kubeconfig with CA data and a short-lived token using the local API proxy on port 7445 |

Preview the exact request before install. Review the changes and conflicts. For install, add the short-lived credential and change the action. Revoke the bootstrap grant after use. The worker downloads pinned artifacts over HTTPS and verifies their SHA-256 digests. Review the [pins](src/worker.py) before deploying. A workstation uses [kubelet-workstation](https://github.com/linshuboy/kubelet-workstation) to preserve the host kernel tunables checked by kubelet. A server uses the official upstream binary and may change host settings. Both preserve host swap while setting NoSwap for pods.

The worker can ping the registered InternalIP of a permanent node. IPv4 Echo Requests (type 8, code 0) go through the corresponding Tailscale peer. Connection tracking returns replies to the worker with the original InternalIP. If the tunnel route disappears, the worker drops these probes. Incoming pings to the host stay with the host.

## Networking

The worker requires nftables and iptables. It does not enable IPv4 forwarding on the host. Keep packet mark bit `0x20000000` free on the dedicated worker link. Two marked FORWARD hooks work with a default DROP policy. The worker namespace owns its transit NAT. Keep the package's private nftables tables intact. Do not flush the host firewall.

- On a workstation the path is `compute-worker` ↔ `compute-gateway` ↔ host. The gateway handles address translation and worker traffic policy in its own network namespace. It adds a second veth pair and uses the kernel's forwarding path, with no extra daemon or Tailscale identity. Reserve both `169.254.231.0/30` and `169.254.232.0/30`.
- On a server the path is `compute-worker` ↔ host. The host handles translation and filtering directly. Reserve `169.254.231.0/30` only.

Only enrolled peers can reach the VXLAN, kubelet and health transports. The control plane uses the permanent node address. Direct worker traffic stays on Tailscale even when peers share a physical network. Dropping a tunnel route blocks the affected cluster path. The host retains its own SSH, ICMP and desktop routing. Configure the tailnet to allow the required protocols in both directions.

For membership changes, the cluster owns the `kube-system/compute-worker-peers` ConfigMap and a one-shot notification Job per node. The Job references the ConfigMap, sets no API token, and writes only a wakeup to the dedicated events directory. A systemd path unit activates a one-shot command. It reads the current ConfigMap through the existing local API proxy with the kubelet certificate, checks the node identity and updates peer membership in the relevant namespaces. The Job verifies the acknowledged SHA-256 digest of the nodes JSON. No SSH credentials or persistent agent are needed. Offline nodes need to reconnect before a new authorization set can take effect.

## Host integration

The workstation mount namespace provides its own device tree, including FUSE and, when requested, NVIDIA and associated DRM devices. Its OOM watcher reads the kernel log via a dedicated read-only bind mount. It omits host input devices, disks and desktop shared memory. The GPU plugin should mount only the required driver files, kubelet device-plugin sockets and the dedicated CDI output directory. A privileged workload still has powerful kernel access. Only enroll into a trusted cluster.

The runtime binds a private JuiceFS cache over /var/jfsCache. Original cache contents and existing directory modes stay on the host. New public mount targets use mode 0755. The worker state and credentials remain private. A systemd path unit watches resolver changes and updates the private DNS file and the nftables resolver set. New forwarding hooks follow existing user rules. A peer-scoped identity SNAT binding at the outer hop keeps Tailscale masquerading from hiding the original sender before peer validation. Enrollment checks dedicated routes, port conflicts and firewall ownership.

## Workstation disk protection and GPU status

The workstation uses available bytes on the volume holding `/var/lib/cluster-elastic`. On a 468 GiB or larger volume it warns at 40 GiB, pauses new scheduling at 30 GiB, and permits scheduling again above 35 GiB once DiskPressure clears. Smaller volumes scale all four limits by the rounded-up capacity in GiB divided by 468. The dedicated kubelet reclaims unused Worker images at 85% use on the reference disk, targeting 80%. A higher free-space warning can trigger earlier collection. At less than 20 GiB available, native hard eviction can terminate pods if reclamation is insufficient. CPU, memory, inode and server defaults remain in effect. Node and image filesystem eviction signals use kubelet's native filesystem accounting.

Root can set all four workstation limits in `/var/lib/cluster-elastic/disk-policy.json`. For example:

```json
{"warningGiB":40,"pauseGiB":30,"hardGiB":20,"resumeGiB":35}
```

Run `sudo compute-worker disk-policy` to apply a change. Delete the override and run the command to recalculate defaults. A changed kubelet configuration requires a restart of only the enrolled kubelet, also during managed upgrade. The separate runtime keeps running. The hard threshold applies immediately to existing workloads.

A systemd one-shot checks disk space and GPU availability at startup and at one-minute intervals. Driver module and library changes also trigger it. A private device snapshot missing a recovered GPU requires drained repair. The health check only reports the problem. Using the current kubelet certificate and the existing API proxy, it updates changed `compute.cluster.io/` disk and GPU labels, boot ID, driver versions and workstation thresholds on its own Node. A server follows native DiskPressure. A probe failure leaves the driver, host and running workloads alone.

## Recovery and delegated maintenance

After enrollment, systemd starts the worker at boot. The recovery unit checks its registered identity, network, devices, runtime and kubelet on service failure, at boot and on dependency events. Retries are bounded. A late NVIDIA driver can require a drained rebuild of the private device view. Resolve missing host prerequisites on the host. Recovery never replaces the host driver or restarts the user’s Docker or SSH service.

An administrator may optionally authorize one dedicated Ed25519 key per node. The initial SSH login can use root or a sudo user. Its password, sudo password and personal private key are never enrollment fields. Pass the enrolled identity and the new public key to the privileged tool with action `authorize`. OpenSSH must already accept root public-key authentication. The tool will not reconfigure sshd. It appends a forced-command grant to root’s authorized_keys. The command must be `compute-worker` and the connection must originate from a registered permanent peer over Tailscale. No interactive or forwarding access is granted.

The restricted command accepts `diagnose`, `repair`, `upgrade`, `beginRotation`, `commitRotation` and `revoke`. Verify a replacement key before committing rotation with the new key. Revocation removes both keys during rotation. Keep the signing-in administrator’s original access available for recovery. If the host is offline, revoke locally or reconnect before declaring revocation complete.

The management release and Debian package share a version. A managed upgrade checks the SHA-256 from the management release and independently retrieves the official GitHub checksum over HTTPS. It preserves enrollment, certificate, cached images and running services. Resend the approved transaction after an interrupted update. The DEB contains enrollment and maintenance tools. Its version does not replace independent upstream runtime versions. Upgrading the package does not restart a running kubelet to switch its binary.

## Detach

To detach a worker, stop new scheduling, drain workloads and verify that volumes have been safely unmounted. Send previewRemove followed by remove with the same clusterID, nodeId, nodeName and nodeIP. Removal stops the dedicated runtime and deletes its node credentials, images, logs and ephemeral data. The cluster operator must handle Node deletion and revoke access separately. Removing or replacing an enrolled package is blocked until detach completes.

If enrollment is interrupted, repeat the removal request with the same identity. The package tracks its own units, created directories and network resources. A failure before kubelet can start does not require a working CRI for cleanup. After admission, restore access to the dedicated CRI before removing the worker. Do not delete its state file to bypass the package guard.

## Development

Run `./packaging/test.sh` on a Debian-based build host with Python 3 and dpkg-deb. Tests exercise the installers without enrolling the host. Run [the packet test](tests/network_netns.py) only in a disposable network-isolated container as described in its header. Push a matching version tag, such as `v2027.1.20`, to test, rebuild, attest and publish the package. The package has its own version, independent of Kubernetes.

## License

The installer is distributed under the [MIT License](LICENSE). Independently downloaded projects keep their own licenses. See [Kubernetes](https://github.com/kubernetes/kubernetes), [containerd](https://github.com/containerd/containerd), [runc](https://github.com/opencontainers/runc), [cri-tools](https://github.com/kubernetes-sigs/cri-tools) and [CNI plugins](https://github.com/containernetworking/plugins).
