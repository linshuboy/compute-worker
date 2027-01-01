# compute-worker

A small Debian package for enrolling a Linux server or workstation as an external Kubernetes worker over Tailscale. The same package handles both roles. It installs two Python modules and a command, with no cluster credentials or bundled container runtime.

## Scope

- Debian or Ubuntu on Linux amd64, systemd, cgroup v2 with swap accounting, IPv4 forwarding already enabled and an active tailscale0 interface.
- The cluster must have compatible Cilium VXLAN networking, reachable Tailscale peers on the permanent nodes, a working bootstrap and certificate approval flow, and access controls for external workers. This tool does not configure the control plane.
- Optional NVIDIA GPU support requires a working host driver, NVML, the NVIDIA CDI hook and a device plugin in the cluster.
- Use trusted nodes and a trusted cluster. Enrollment runs as root, creates systemd units, a dedicated veth and targeted iptables rules, and shares the kernel with the host. Separate network and mount namespaces do not provide a virtual machine security boundary.

## Install and verify

Download the Debian package and SHA256SUMS from the [release](https://github.com/linshuboy/compute-worker/releases). Verify the artifact before installation. No daemon starts until enrollment.

```sh
sha256sum -c SHA256SUMS
gh attestation verify compute-worker_1.0.1-1_amd64.deb --repo linshuboy/compute-worker
sudo dpkg -i compute-worker_1.0.1-1_amd64.deb
```

Use the standard input of `sudo -n /usr/sbin/compute-worker` from a trusted provisioning client. Each invocation accepts one JSON object. Successful calls print one JSON document, errors go to stderr with a nonzero exit code. Diagnostics and previews are in Chinese. Keep bootstrap credentials out of shell arguments, logs and source control.

| Field | Meaning |
|---|---|
| action | preview, install, previewRemove or remove |
| clusterID | Stable cluster identity such as the kube-system namespace UID |
| nodeId, nodeIP, nodeName | Local Tailscale device ID, Tailscale IPv4 and Kubernetes node name |
| purpose | Required for preview and install. Use workstation or server |
| peers | Array of internalIP and tailnetIP pairs for permanent nodes |
| controlPlaneIP, controlPlanePort | Registered control plane internal address and port 6443 |
| clusterDNS, clusterDomain, vxlanPort | Actual Kubernetes DNS and Cilium configuration |
| cpu, memoryMiB, gpu | Integers for CPU and memory (zero means unlimited) and a boolean GPU switch |
| bootstrapKubeconfig | Install only. A JSON-encoded kubeconfig with CA data and a short-lived token using the local API proxy on port 7445 |

Preview the exact request before install. Review the changes and conflicts. For install, add the short-lived credential and change the action. Revoke the bootstrap grant after use. The worker downloads pinned artifacts over HTTPS and verifies their SHA-256 digests. Review the [pins](src/worker.py) before deploying. A workstation uses [kubelet-workstation](https://github.com/linshuboy/kubelet-workstation) to preserve the host kernel tunables checked by kubelet. A server uses the official upstream binary and may change host settings. Both preserve host swap while setting NoSwap for pods.

The worker can ping the registered InternalIP of a permanent node. IPv4 Echo Requests (type 8, code 0) go through the corresponding Tailscale peer. Connection tracking returns replies to the worker with the original InternalIP. If the tunnel route disappears, the worker drops these probes. Incoming pings to the host stay with the host.

To detach a worker, stop new scheduling, drain workloads and verify that volumes have been safely unmounted. Send previewRemove followed by remove with the same clusterID, nodeId, nodeName and nodeIP. Removal stops the dedicated runtime and deletes its node credentials, images, logs and ephemeral data. The cluster operator must handle Node deletion and revoke access separately. Removing or replacing an enrolled package is blocked until detach completes.

## Development

Run `./packaging/test.sh` on a Debian-based build host with Python 3 and dpkg-deb. Tests exercise the installers without enrolling the host. Push a matching version tag, such as `v1.0.1-1`, to test, rebuild, attest and publish the package. The package has its own version, independent of Kubernetes.

## License

The installer is distributed under the [MIT License](LICENSE). Independently downloaded projects keep their own licenses. See [Kubernetes](https://github.com/kubernetes/kubernetes), [containerd](https://github.com/containerd/containerd), [runc](https://github.com/opencontainers/runc), [cri-tools](https://github.com/kubernetes-sigs/cri-tools) and [CNI plugins](https://github.com/containernetworking/plugins).
