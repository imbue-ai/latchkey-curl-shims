#!/usr/bin/env bash
# Install the CMake and ninja the darwin and linux-gnu release legs build
# with, at pinned versions, each archive checked against a pinned sha256
# before it is unpacked. Prints the directory to put on PATH.
#
#   install-build-tools.sh <triple> <dest-dir>
#
# The linux-musl legs take both from Alpine's signed packages instead,
# inside the digest-pinned alpine image (release.yml): these builds are
# glibc binaries and do not run there.
#
# CMake stays on 3.31: CMake 4 refuses a project whose
# cmake_minimum_required is below 3.5, which a bundled dependency may be.
# The CMake sums are Kitware's published cmake-<v>-SHA-256.txt; ninja
# publishes none, so its sums are of the release assets as downloaded when
# the pin was set. To bump, change a version and its sums together.
set -euo pipefail

triple="$1"
dest="$2"

cmake_version=3.31.12
ninja_version=1.13.2

case "${triple}" in
    *-apple-darwin)
        cmake_asset="cmake-${cmake_version}-macos-universal.tar.gz"
        cmake_sha256=799af7fd545db9bf1b9cfe72f8095880e727a2d4e0df0e3dffc3bc7b95c2d3b0
        cmake_bin="cmake-${cmake_version}-macos-universal/CMake.app/Contents/bin"
        ninja_asset=ninja-mac.zip
        ninja_sha256=c99048673aa765960a99cf10c6ddb9f1fad506099ff0a0e137ad8960a88f321b
        ;;
    x86_64-unknown-linux-gnu)
        cmake_asset="cmake-${cmake_version}-linux-x86_64.tar.gz"
        cmake_sha256=0dc2e9a6860f06bf10bd8fadc03e35d9eeb4df46e33763a7e480e987758f385c
        cmake_bin="cmake-${cmake_version}-linux-x86_64/bin"
        ninja_asset=ninja-linux.zip
        ninja_sha256=5749cbc4e668273514150a80e387a957f933c6ed3f5f11e03fb30955e2bbead6
        ;;
    aarch64-unknown-linux-gnu)
        cmake_asset="cmake-${cmake_version}-linux-aarch64.tar.gz"
        cmake_sha256=83f8fd91d2038a56556e1400390fcfe42f79602940c494f6c6f1cdae7f9e7f40
        cmake_bin="cmake-${cmake_version}-linux-aarch64/bin"
        ninja_asset=ninja-linux-aarch64.zip
        ninja_sha256=fd2cacc8050a7f12a16a2e48f9e06fca5c14fc4c2bee2babb67b58be17a607fc
        ;;
    *)
        echo "install-build-tools.sh: no pinned tools for ${triple}" >&2
        exit 1
        ;;
esac

fetch() {
    local url="$1" file="$2" sha256="$3"
    curl -fsSL --retry 3 --proto '=https' -o "${file}" "${url}"
    echo "${sha256}  ${file}" | shasum -a 256 -c - >&2
}

mkdir -p "${dest}/bin"
cd "${dest}"
fetch "https://github.com/Kitware/CMake/releases/download/v${cmake_version}/${cmake_asset}" \
    "${cmake_asset}" "${cmake_sha256}"
tar -xzf "${cmake_asset}"
fetch "https://github.com/ninja-build/ninja/releases/download/v${ninja_version}/${ninja_asset}" \
    "${ninja_asset}" "${ninja_sha256}"
unzip -o -q "${ninja_asset}" -d bin
chmod +x bin/ninja

# CMake first, so its bin dir wins over any cmake the runner image has.
echo "${dest}/${cmake_bin}"
echo "${dest}/bin"
