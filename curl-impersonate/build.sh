#!/usr/bin/env bash
# Build upstream curl-impersonate for one triple and stage the binary
# with the license notices it must travel with. Run by
# .github/workflows/release.yml, on the runner for the darwin and
# windows legs, in an `ubuntu:24.04` container for the linux-gnu legs
# and in an `alpine:3.21` container for the linux-musl legs, and
# runnable by hand the same way (README.md). On Windows it runs in Git
# Bash and builds with upstream's own win/build.bat.
#
#   build.sh <triple> <upstream-checkout> <out-dir>
#
# Writes <out-dir>/curl-impersonate-<triple>/ holding the stripped
# binary, the license notices of everything linked into it, and a SOURCE
# file naming the upstream commit, the fixes in backports/ and the build.
set -euo pipefail

triple="$1"
upstream="$2"
out="$3"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Mirrors upstream's own Linux builds: the binary reads the host's CA
# store the way the system curl does; SSL_CERT_FILE overrides it.
linux_ca_flags=(-DCURL_CA_PATH=/etc/ssl/certs -DCURL_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt)

# The version and date the binary reports (`curl-impersonate --version`)
# come from pin.env and the upstream commit rather than from git describe
# and the clock, so every leg reports the same ones and a rebuild of the
# same commit gives the same bytes. Inside the musl container there is no
# git, so the workflow passes SOURCE_DATE_EPOCH in.
upstream_tag="$(sed -n 's/^UPSTREAM_TAG=//p' "${here}/pin.env")"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "${upstream}" log -1 --format=%ct)}"

# IDN is off everywhere: we never resolve an internationalized host, and
# libidn2 is the one LGPL component in upstream's Linux builds.
args=(-G Ninja -DCMAKE_BUILD_TYPE=Release -DUSE_LIBIDN2=OFF -DCURL_IMPERSONATE_VERSION="${upstream_tag#v}")
case "${triple}" in
    *-apple-darwin)
        args+=(-DCMAKE_OSX_DEPLOYMENT_TARGET=11.0)
        ;;
    *-linux-gnu)
        args+=("${linux_ca_flags[@]}")
        ;;
    *-pc-windows-msvc)
        # Upstream's Windows build, which its own CI runs: clang-cl from
        # the newest Visual Studio, the static C runtime, and curl
        # trusting the Windows certificate store. Into ${upstream}/build,
        # as below.
        ;;
    *-linux-musl)
        args+=("${linux_ca_flags[@]}")
        # Upstream hands no linker flags on to its sub-builds, but it does
        # hand on the compilers, so the wrappers make every executable
        # link static, curl's included; see cc-static-cxx.
        args+=(-DCMAKE_C_COMPILER="${here}/cc-static-cxx" -DCMAKE_CXX_COMPILER="${here}/c++-static")
        ;;
    *)
        echo "build.sh: unknown triple ${triple}" >&2
        exit 1
        ;;
esac

# Upstream's CMake applies one patch file to curl, so ours go at the end of
# it. The first line of each names its CVE, which is how a second run over
# the same checkout knows it is already there. A patch that no longer
# applies, as after a pin bump, fails the build.
backported=()
for patch in "${here}"/backports/*.patch; do
    [[ -e "${patch}" ]] || continue
    title="$(head -n 1 "${patch}")"
    backported+=("${title##* }")
    if ! grep -qF "${title}" "${upstream}/patches/curl.patch"; then
        cat "${patch}" >> "${upstream}/patches/curl.patch"
    fi
done

# Every upstream source tarball (curl, BoringSSL, nghttp2/3, ngtcp2,
# brotli, zstd, zlib, c-ares) is fetched by upstream's CMakeLists.txt with a
# URL_HASH, so a moved tarball fails here.
exe=""
if [[ "${triple}" == *-windows-* ]]; then
    exe=.exe
fi
bin="${upstream}/build/deps/build/curl/src/curl-impersonate${exe}"
case "${triple}" in
    *-pc-windows-msvc)
        # MSYS_NO_PATHCONV keeps Git Bash from reading `/d` and `/c` as
        # paths. The binary has no symbols to strip: they are in a .pdb.
        (cd "${upstream}" && MSYS_NO_PATHCONV=1 cmd.exe /d /c 'win\build.bat vcvars64')
        ;;
    *)
        cmake -S "${upstream}" -B "${upstream}/build" "${args[@]}"
        cmake --build "${upstream}/build" --parallel
        case "${triple}" in
            *-apple-darwin) strip -x "${bin}" ;;
            *) strip "${bin}" ;;
        esac
        file "${bin}"
        ;;
esac
"${bin}" --version

if [[ "${triple}" == *-linux-musl ]] && file "${bin}" | grep -q 'dynamically linked'; then
    echo "build.sh: ${bin} is dynamically linked" >&2
    exit 1
fi

# The workflow passes the commit in; inside the musl container the
# checkout belongs to another uid and git would refuse to read it.
commit="${UPSTREAM_COMMIT:-$(git -C "${upstream}" rev-parse HEAD)}"
stage="${out}/curl-impersonate-${triple}"
rm -rf "${stage}"
mkdir -p "${stage}"
cp "${bin}" "${stage}/curl-impersonate${exe}"
deps="${upstream}/build/deps/src"
cp "${upstream}/LICENSE" "${stage}/LICENSE-curl-impersonate"
cp "${deps}/curl/COPYING" "${stage}/LICENSE-curl"
cp "${deps}/boringssl/LICENSE" "${stage}/LICENSE-boringssl"
cp "${deps}/nghttp2/COPYING" "${stage}/LICENSE-nghttp2"
cp "${deps}/nghttp3/COPYING" "${stage}/LICENSE-nghttp3"
cp "${deps}/ngtcp2/COPYING" "${stage}/LICENSE-ngtcp2"
cp "${deps}/brotli/LICENSE" "${stage}/LICENSE-brotli"
cp "${deps}/zstd/LICENSE" "${stage}/LICENSE-zstd"
cp "${deps}/zlib/LICENSE" "${stage}/LICENSE-zlib"
cp "${deps}/cares/LICENSE.md" "${stage}/LICENSE-c-ares"
{
    echo "lexiforest/curl-impersonate ${commit}"
    for cve in ${backported[@]+"${backported[@]}"}; do
        echo "backported to curl: ${cve}"
    done
    echo "built by ${BUILD_URL:-$(hostname) $(date -u +%Y-%m-%dT%H:%M:%SZ)}"
} > "${stage}/SOURCE"
echo "build.sh: staged ${stage}"
