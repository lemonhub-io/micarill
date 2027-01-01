#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <release-tag-or-version> <binary> <output-dir>" >&2
  exit 2
fi

tag="$1"
binary="$2"
output_dir="$3"
version="${tag#v}"
arch="amd64"

if [[ ! "$version" =~ ^[0-9][A-Za-z0-9.+~-]*$ ]]; then
  echo "invalid Debian version derived from '$tag': '$version'" >&2
  exit 1
fi
if [ ! -f "$binary" ]; then
  echo "binary not found: $binary" >&2
  exit 1
fi

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
root="$work/root"
mkdir -p "$root"
chmod 0755 "$root"

install -Dm0755 "$binary" "$root/usr/bin/micarill"
install -Dm0644 "$here/micarill.desktop" "$root/usr/share/applications/micarill.desktop"
install -Dm0644 "$here/micarill.svg" "$root/usr/share/icons/hicolor/scalable/apps/micarill.svg"
install -Dm0644 "$here/micarill-256.png" "$root/usr/share/icons/hicolor/256x256/apps/micarill.png"
install -Dm0644 "$repo/LICENSE" "$root/usr/share/doc/micarill/copyright"
install -Dm0644 "$repo/README.md" "$repo/README.zh-CN.md" "$root/usr/share/doc/micarill/"

mkdir -p "$work/debian"
cat > "$work/debian/control" <<'EOF'
Source: micarill
Section: net
Priority: optional
Maintainer: lemonhub-io <305792375+lemonhub-io@users.noreply.github.com>
Standards-Version: 4.6.2

Package: micarill
Architecture: amd64
Description: Local-first GitHub network optimizer
EOF

shlibs="$(cd "$work" && dpkg-shlibdeps -O "$root/usr/bin/micarill" | sed -n 's/^shlibs:Depends=//p')"
if [ -z "$shlibs" ]; then
  echo "failed to compute package dependencies" >&2
  exit 1
fi
if [[ "$shlibs" != *gtk-3* || "$shlibs" != *webkit2gtk-4.1* ]]; then
  echo "error: binary is not linked against GTK 3 and WebKitGTK 4.1; build with the production and webkit2_41 tags" >&2
  exit 1
fi

mkdir -p "$root/DEBIAN"
chmod 0755 "$root/DEBIAN"
cat > "$root/DEBIAN/control" <<EOF
Package: micarill
Version: $version
Section: net
Priority: optional
Architecture: $arch
Maintainer: lemonhub-io <305792375+lemonhub-io@users.noreply.github.com>
Installed-Size: $(du -sk "$root" | cut -f1)
Depends: $shlibs
Homepage: https://github.com/lemonhub-io/micarill
Description: Local-first GitHub network optimizer
 MicaRill improves GitHub connectivity with encrypted DNS, verified
 IP selection and a loopback HTTP proxy. Connections are dialed
 directly from the local machine without a VPN or remote relay.
EOF

mkdir -p "$output_dir"
out="$(cd "$output_dir" && pwd)/micarill_${version}_${arch}.deb"
dpkg-deb --root-owner-group --build "$root" "$out" >/dev/null
echo "$out"
