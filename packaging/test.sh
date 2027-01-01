#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -IB -m unittest discover -s tests
./build.sh
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
package=$(awk '{print $2}' dist/SHA256SUMS)
dpkg-deb --raw-extract "dist/$package" "$work"
test "$(dpkg-deb -f "dist/$package" Architecture)" = amd64
(cd "$work" && md5sum -c DEBIAN/md5sums)
test -x "$work/usr/sbin/compute-worker"
test -x "$work/DEBIAN/prerm"
# The remote enrollment preview imports the extracted package before dpkg runs.
python3 -IB -c 'import runpy, sys; runpy.run_path(sys.argv[1])' "$work/usr/lib/compute-worker/worker.py"
test ! -e "$work/var"
test ! -e "$work/etc"
sed "s|/var/lib/cluster-elastic|$work/state|" "$work/DEBIAN/prerm" > "$work/check"
sh "$work/check" remove
mkdir "$work/state"
touch "$work/state/state.json"
for action in upgrade failed-upgrade remove; do
    if sh "$work/check" "$action"; then exit 1; fi
done
rm "$work/state/state.json"
for action in upgrade failed-upgrade remove; do
    sh "$work/check" "$action"
done
# Prove a package build is independent of the caller's umask.
cp "dist/$package" "$work/first.deb"
(umask 077; ./build.sh)
cmp "dist/$package" "$work/first.deb"
