#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Bu betik CI ortamında sudo ile çalıştırılmalı." >&2
  exit 1
fi

if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
else
  echo "/etc/os-release okunamadı; Ubuntu codename belirlenemedi." >&2
  exit 1
fi
CODENAME="${VERSION_CODENAME:-}"
[ -n "$CODENAME" ] || {
  echo "Ubuntu VERSION_CODENAME bulunamadı." >&2
  exit 1
}

# Ubuntu'nun amd64 arşivleri ARM paketlerini barındırmaz; ARM cross-build
# bağımlılıkları ports arşivinden alınır. Varsayılan arşivi amd64 ile sınırla.
dpkg --add-architecture arm64
dpkg --add-architecture armhf

if [ -f /etc/apt/sources.list.d/ubuntu.sources ]; then
  grep -q '^Architectures: amd64$' /etc/apt/sources.list.d/ubuntu.sources || \
    sed -i '/^Signed-By:/a Architectures: amd64' /etc/apt/sources.list.d/ubuntu.sources
fi

cat > /etc/apt/sources.list.d/xfolder-arm-ports.list <<EOF
deb [arch=arm64,armhf] http://ports.ubuntu.com/ubuntu-ports ${CODENAME} main universe
deb [arch=arm64,armhf] http://ports.ubuntu.com/ubuntu-ports ${CODENAME}-updates main universe
deb [arch=arm64,armhf] http://ports.ubuntu.com/ubuntu-ports ${CODENAME}-security main universe
EOF

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y \
  build-essential \
  crossbuild-essential-arm64 \
  crossbuild-essential-armhf \
  libarchive-dev \
  libarchive-dev:arm64 \
  libarchive-dev:armhf \
  libtalloc-dev \
  libtalloc-dev:arm64 \
  libtalloc-dev:armhf \
  pkg-config \
  uthash-dev

echo "PRoot source-build toolchains installed (Ubuntu ${CODENAME}; amd64, arm64, armhf)."
