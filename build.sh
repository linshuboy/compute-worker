#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
umask 022
# Use an uncompressed archive to keep this small package byte-identical across builders.
export SOURCE_DATE_EPOCH=0 LC_ALL=C
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
pkg=$work/root
install -Dm644 packaging/control "$pkg/DEBIAN/control"
install -Dm755 packaging/prerm "$pkg/DEBIAN/prerm"
install -Dm755 src/worker.py "$pkg/usr/lib/compute-worker/worker.py"
install -Dm644 src/network.py "$pkg/usr/lib/compute-worker/network.py"
install -Dm644 src/health.py "$pkg/usr/lib/compute-worker/health.py"
install -Dm644 src/devices.py "$pkg/usr/lib/compute-worker/devices.py"
install -Dm644 src/recovery.py "$pkg/usr/lib/compute-worker/recovery.py"
install -Dm644 src/maintenance.py "$pkg/usr/lib/compute-worker/maintenance.py"
install -Dm644 LICENSE "$pkg/usr/share/doc/compute-worker/copyright"
mkdir -p "$pkg/usr/sbin"
ln -s ../lib/compute-worker/worker.py "$pkg/usr/sbin/compute-worker"
(cd "$pkg" && find usr -type f -print0 | sort -z | xargs -0 md5sum > DEBIAN/md5sums)
version=$(awk '/^Version: / {print $2}' packaging/control)
name="compute-worker_${version}_amd64.deb"
mkdir -p dist
dpkg-deb --root-owner-group -Znone --build "$pkg" "dist/$name"
(cd dist && sha256sum "$name" > SHA256SUMS && sha256sum -c SHA256SUMS)
