#!/bin/bash
# Boot OpenWrt, click, and write the page: ./run.sh [work directory]
# PENGUIN: the penguin wrapper (default: from PATH). PENGUIN_IMAGE: the image.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mkdir -p "${1:-$here/work}" && cd "${1:-$here/work}" && pwd)
penguin=${PENGUIN:-penguin}
image=${PENGUIN_IMAGE:-rehosting/penguin:v3.1.68}
fw=openwrt-24.10.4-armsr-armv8-rootfs.tar.gz
url=https://downloads.openwrt.org/releases/24.10.4/targets/armsr/armv8/$fw
sum=b9e784570872f0c3875d75c54eba842fa6f8a9fb2503897080db240fff6431a3

cd "$work"
[ -f openwrt.tar.gz ] || curl -fL -o openwrt.tar.gz "$url"
echo "$sum  openwrt.tar.gz" | sha256sum -c -

# --subnet none: the container has no network, so only the plugin inside it can
# reach the router.
"$penguin" --image "$image" --subnet none init openwrt.tar.gz --force
cp -r "$here/patches" "$here/plugins.d" projects/openwrt/
"$penguin" --image "$image" --subnet none run projects/openwrt --timeout 1200
python3 "$here/report.py" projects/openwrt/results/latest -o index.html
echo "Open $work/index.html"
