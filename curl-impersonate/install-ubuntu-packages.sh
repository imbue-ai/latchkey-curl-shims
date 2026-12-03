#!/usr/bin/env bash
# Install, as root inside a fresh `ubuntu:24.04` container, the packages
# the linux-gnu legs build with (gcc, g++, binutils, libc headers and the
# rest of build-essential), exactly as Ubuntu's archive held them at one
# moment: the snapshot below, served by snapshot.ubuntu.com.
#
#   install-ubuntu-packages.sh <ca-file>
#
# <ca-file> is a CA bundle apt trusts for that https fetch, the runner's
# own; the image has none until ca-certificates is installed. apt checks
# every index against Ubuntu's archive key, which the image carries.
#
# A fresh container, because a runner already has build-essential
# installed, newer than any snapshot, and apt never downgrades: on the
# runner the snapshot would pin nothing. To bump, move the stamp and run
# release.yml by hand before tagging.
set -euo pipefail

snapshot=20261201T000000Z
ca_file="$1"

rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
cat > /etc/apt/sources.list.d/ubuntu-snapshot.sources <<EOF
Types: deb
URIs: https://snapshot.ubuntu.com/ubuntu/${snapshot}
Suites: noble noble-updates noble-security
Components: main universe
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
EOF

# An index apt could not fetch is only a warning to `apt-get update`,
# which then leaves nothing to install; Error-Mode=any makes it fail.
apt=(apt-get -o "Acquire::https::CAInfo=${ca_file}" -o Acquire::Retries=5
    -o APT::Get::Always-Include-Phased-Updates=true)
"${apt[@]}" -o APT::Update::Error-Mode=any update
DEBIAN_FRONTEND=noninteractive "${apt[@]}" install -y --no-install-recommends \
    build-essential ca-certificates file patch perl
gcc --version | head -1
