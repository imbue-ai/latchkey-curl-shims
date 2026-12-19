# latchkey-curl-shims

The two `curl` binaries that sit between [latchkey](https://github.com/imbue-ai/latchkey)
and hosts behind Cloudflare's bot wall. Each release ships one tarball
per platform holding both, under the names everything that uses them
expects:

| binary | what it is |
|---|---|
| `latchkey-curl-router` | The `curl` that `LATCHKEY_CURL` points at. A small Rust program: an invocation whose service's desktop-proxy rules (below) name a connected desktop is rewritten onto the latchkey gateway on that computer. Otherwise, an invocation carrying the private `X-Imbue-Impersonate` header is rewritten (that header and the caller's browser-identity headers dropped, `--impersonate <profile>` put in front; the profile comes from the header's value, see below) and handed to the impersonating curl next to it. Anything else goes to the system `curl` untouched. |
| `curl-impersonate` | Upstream [curl-impersonate](https://github.com/lexiforest/curl-impersonate), with curl's own security fixes where upstream's curl lacks them (["Backported fixes"](#backported-fixes)): a curl with a patched BoringSSL and a built-in `--impersonate <browser>` flag that presents Chrome's TLS and HTTP/2 fingerprint. **On its own it does not impersonate**: without `--impersonate` it is a plain curl 8.x and gets the same `403` a stock curl does. The router is what adds the flag. |

Some of the hosts datalib mirrors, `claude.ai` and `chatgpt.com` today,
reject any client whose TLS handshake does not look like a browser's. A
stock `curl` gets a `403` with `cf-mitigated: challenge`, whatever
cookies it carries. Requests to those hosts go out through the
impersonating curl instead.

Only the router understands the marker headers, so **point
`LATCHKEY_CURL` at the router, never at the impersonator directly.**
The router finds the impersonator as a sibling of its own canonical
path, so the two must be installed in the same directory. A hand-run
impersonating request looks like this:

```sh
LATCHKEY_CURL=/path/to/latchkey-curl-router \
    latchkey curl -sS --compressed -H 'X-Imbue-Impersonate: 1' https://claude.ai/api/organizations
```

Pass `--compressed` yourself. The Chrome profile advertises
`Accept-Encoding: gzip, deflate, br, zstd`, so the reply comes back
compressed, and the router hands it on that way rather than asking the
impersonating curl to decode it: curl's `-D` header dump would keep
describing the encoded body, and anything that re-serves the body from
that dump (latchkey's gateway does) would frame it with the wrong
length. Decoding is the job of the curl at the last hop, the one you
run. Through a latchkey gateway that is the workspace's `curl`, which
must be able to decode every coding Chrome advertises (Debian's and
Ubuntu's can).

The marker's value names the `--impersonate` target:
`X-Imbue-Impersonate: chrome131` asks for that profile, and `1` (the
original spelling) or an empty value asks for the default, which is
`DATALIB_IMPERSONATE_PROFILE` if set, else `chrome150`. Either is
passed through as-is; a name curl-impersonate does not know fails the
request with exit 43 and a message naming a valid one.

On a marked request the router drops the caller's copies of the headers
the profile sends with Chrome's values, since curl would otherwise let
them replace the profile's: `User-Agent`, `Accept-Encoding`,
`Accept-Language`, the `sec-ch-ua*` client hints, the `Sec-Fetch-*`
headers, `Upgrade-Insecure-Requests` and `Priority`. `Accept` and every
other header stay the caller's.

## Arguments in a config file

A command line can be read by every process on the machine, and the
arguments latchkey hands curl carry credentials. So latchkey (3.28 and
later, where the system has `/dev/fd`) writes them to a curl config
file instead and runs the router as `curl [-q] --config /dev/fd/3`. The
file is deleted before it is written, so it has no name and reaches
curl only as an inherited descriptor.

The router reads that file back into the arguments it stands for and
routes by them exactly as it routes a command line: the marker headers,
the matched service and the URL are all found there. It hands the curl
it picks a config file of its own, made the same way, so the arguments
it adds (`--impersonate`, a desktop gateway's password) stay off the
command line too. A `-q` in front stays in front.

Only that exact shape is read this way: `--config <file>` (or `-K`),
alone or behind `-q`/`--disable`. Any other invocation is a command
line, as before, and a `--config` inside it is curl's to handle.

## On Windows

The Windows tarball holds `latchkey-curl-router.exe` and
`curl-impersonate.exe`, and the router looks for `curl-impersonate.exe`
beside itself and for `curl.exe` on `PATH` (Windows 10 and later ship
one in `System32`). Three things differ from the other platforms:

1. **Nothing is exec'd**, since Windows cannot replace a running
   process. The router starts the curl it picks as a child that shares
   its stdin, stdout and stderr, waits for it, and exits with its exit
   code. Before that it puts itself in a job object made with
   `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, which the child inherits, so
   a router its caller kills takes its curl with it rather than leaving
   it running on with the caller's pipes.
2. **Latchkey conceals nothing there.** A Windows process inherits no
   descriptor it can open by path, so latchkey runs the router with
   its arguments, credentials included, on the command line, and the
   router hands them on the same way.
3. **A config file handed to the router is passed on by name.** For a
   caller that does run it as `--config <file>`, the router writes the
   arguments it hands on to a new file in the user's temporary
   directory, which other users cannot read, and removes it once the
   curl has exited. A router killed before then leaves it there.

The impersonator trusts the Windows certificate store, as upstream's
Windows build does (`CURL_CA_NATIVE`).

## The desktop proxy

A request can be made to leave from one of the user's own computers
instead of from the machine the router runs on: the router hands it to
the system curl, addressed to the `/gateway/<url>` endpoint of the
latchkey gateway on that computer, with everything else in the
invocation kept as it was. Which requests get this, and from which
computers, is a JSON file of rules; which of those computers is
connected right now is decided per invocation from the device records
the user's desktops keep on this machine. Two environment variables say
where things are:

| variable | meaning |
|---|---|
| `LATCHKEY_DESKTOP_PROXY_CONFIG` | Path of the config file. Unset or empty: nothing is proxied. Set but missing, unreadable or not a JSON object: every invocation fails with exit 2, since routing was asked for and is not happening. |
| `LATCHKEY_EXTENSION_DEVICES_DIR` | Directory of device records, one `<device_id>.json` per connected desktop. Unset or empty: `/run/mngr-latchkey/devices`. |

The second is a variable minds already gives the VPS gateway for its
desktop-forwarding extension; the gateway runs the router as a child, so
the router inherits it.

### The rules

The file holds one object. Each key is a latchkey service name and each
value is that service's rules: an ordered list of the places its
requests may leave from.

```json
{
  "slack": ["self"],
  "github": ["desktop-id-1", "desktop-id-2"],
  "gitlab": ["desktop-id-1", "desktop-id-2", "self"]
}
```

A rule is one of two things:

| rule | meaning |
|---|---|
| `self` | This machine's own egress: the request goes out from here, the way an unproxied one does. |
| anything else | One desktop, by the device id its record is named after. |

**Every rule names the device it is about.** There is no "any desktop"
rule: a permission is granted to one device, so a rule that let the
request go to whichever computer the user happened to be at would be
asking for a permission it cannot name.

The rules are tried in order and the first one that is satisfied carries
the request. **Tried** means only "is it connected": the request is sent
once, to the first desktop the rules reach, and a failure there is a
failed request, not a reason to try the next rule. `self` needs nothing
to be connected, so it is always satisfied and no rule after it is ever
reached.

**The implicit default is `["self"]`**, so a service that leaves from
here needs no entry at all; the examples above spell `slack` out only to
show the form. A service the file does not mention, a request latchkey
matched to no service, and every request when
`LATCHKEY_DESKTOP_PROXY_CONFIG` is unset all go out from this machine.
An empty list, `[]`, is the opposite: nowhere to go, so those requests
fail.

A bare string is read as a one-rule list (`"github": "desktop-id-1"`). A
rule that is not a string, or is the empty string, fails every
invocation with exit 2: a config that does not mean what it says would
send requests from the wrong address.

**The old config still works.** It gave each service one JavaScript
value and could say only "proxied" or "not". A falsy one (`false`, `0`,
`""`, `null`) is read as `["self"]`, and a truthy one keeps doing what it
did: the request goes to whichever desktop is connected, the one seen
most recently when several are. No rule can ask for that, since it names
no device; it is kept only so a file written before this format is not
broken by it, and such a file should be rewritten to name devices. The
one thing that did change for it is the three-minute window below — a
desktop whose keepalives stopped is no longer chosen, where before the
request went to its port and failed there.

### Naming the desktop in the request

A caller can pick among the desktops the rules allow with an
`X-Latchkey-Device` header, whose value is one device id:

```sh
latchkey curl -sS -H 'X-Latchkey-Device: desktop-id-2' https://slack.com/api/users.list
```

The header replaces the walk through the rules, but not the rules
themselves: one of them must name the desktop it asks for, wherever that
rule sits in the order. A desktop no rule names is refused with exit 2,
and so is a value that is not the id of a device with a record here: a
wildcard like `*`, a list of ids, a rule name, an empty value. How long
ago that desktop was last heard from is then not checked, since the
caller named it on purpose. Like latchkey's own header, every occurrence
is dropped from the invocation before curl runs.

Under the old config's truthy value the header is the only way to choose
at all, and it accepts any connected desktop, since that value already
allowed every one of them.

### The device records

The user may be connected from several desktops at once, each with its
own reverse tunnel into this machine's loopback on a port of its own.
Each desktop writes a record when it connects and touches it with every
keepalive, about once a minute, so a record touched in the last **three
minutes** is a desktop still there, and the one touched most recently is
the desktop the user is at. Both are looked up afresh on every
invocation. A record older than that is a desktop that went away,
perhaps without cleaning up, and no rule is satisfied by it — which is
what lets the rule after it, another desktop or `self`, take the
request. The record's name without `.json` is the device id rules name it
by; only `.json` files count, and `self.json` is ignored, since no rule
could name it. Two records touched in the same
instant are ordered by name, so the choice is the same every time. A
file whose metadata cannot be read is skipped with a warning on stderr
rather than failing the request, and so is the whole directory when it
cannot be listed: no desktop is seen, which is a thing the rules have an
answer for.

```json
{
  "port": 41231,
  "gateway_password": "...",
  "permissions_override": "..."
}
```

| key | meaning |
|---|---|
| `port` | Loopback port of the desktop's tunnel; the gateway is reached as `http://127.0.0.1:<port>`. Required: a whole number from 1 to 65535. |
| `gateway_password` | The desktop gateway's listen password, sent as `X-Latchkey-Gateway-Password`. Absent or `null`: no password is sent. Anything but a non-empty string: exit 2. |
| `permissions_override` | A permissions-override JWT, sent as `X-Latchkey-Gateway-Permissions-Override`, so the desktop gateway checks the request against the permissions file the JWT names instead of its default one. Same absent and invalid handling as the password. |

Other keys are ignored. The secrets are read from the record on every
invocation because they belong to whichever of the user's computers is
connected, and change when the user moves to another one. The password
the VPS gateway itself listens with (`LATCHKEY_GATEWAY_LISTEN_PASSWORD`)
is a different one and is not used.

A request whose rules call for a desktop and find none fails with exit 2
rather than going out directly, and so does one whose chosen record
cannot be read, is not a JSON object or has no usable `port`. The
operator asked for a different source address on purpose, and a request
from the wrong one is worse than none. Writing `self` at the end of the
rules is how that request is allowed out from here instead.

The request is sent with `X-Latchkey-Gateway-No-Credentials: 1`. The
desktop gateway then injects nothing, since the gateway that ran the
router already did, but it still runs its permission check, and it
refuses the header with a `403` unless it runs with
`LATCHKEY_PASSTHROUGH_UNKNOWN`. Its check sees no `account` metadata, so
a rule allowing these requests cannot be an account-scoped one.

The router does not match URLs itself. Latchkey decides which service a
URL belongs to, by prefix or by pattern, and reports it in the
`X-Latchkey-Matched-Service` header when it runs with
`LATCHKEY_DIAGNOSTIC_HEADERS=1`. Without that setting there is no header
and nothing is proxied. Latchkey sets the header only for a request it
injected credentials into, and puts it ahead of the caller's arguments,
so the router reads the first occurrence. The router drops every
occurrence from the invocation, whichever route it takes, so the header
reaches neither the desktop gateway nor the third party.

The rewritten request is addressed to the last argument of the
invocation, which is where `latchkey curl` and the gateway both put the
URL. The proxy decision comes before the impersonation one: a proxied
request keeps its `X-Imbue-Impersonate` header for the desktop gateway's
own router.

## Layout

```
latchkey-curl-router/  the router, a Cargo crate
  src/main.rs          the program, with its unit tests
  tests/exec.rs        the exec path, against fake curl scripts
curl-impersonate/
  pin.env              the upstream tag and commit we build
  build.sh             upstream's CMake build plus our flags
  backports/           curl's own security fixes, applied on top of upstream's patch
  cc-static-cxx        the C compiler wrapper the musl legs need
  install-build-tools.sh  the pinned CMake and ninja for the darwin and linux-gnu legs, NASM for windows
  accepted-vulnerabilities.txt  known vulnerabilities the check lets through, each with why and until when
scripts/
  check_upstream.py    known vulnerabilities in what the pinned upstream bundles
  test_check_upstream.py  its version matching, on records shaped as NVD and OSV return them, and its backports
integration/           real latchkey through the router, a Go test
.github/
  zizmor.yml           what the workflow audit lets through, each with why
  workflows/
    ci.yml             fmt, clippy, test, check_upstream.py's tests, and a zizmor audit of the workflows, on every push and PR
    integration.yml    the integration test, on every push and PR and daily
    vulnerabilities.yml  the vulnerability checks, daily and on every change to a pin
    release.yml        builds both binaries for seven triples; publishes on a v* tag
```

```sh
cd latchkey-curl-router
cargo test                     # the router's unit tests, and its exec tests off Windows
cargo build --release          # target/release/latchkey-curl-router
```

### The integration test

`integration/` runs the latchkey you give it with `LATCHKEY_CURL` set to
the router, against a local HTTPS server that replies with the headers
and TLS ClientHello it received. A request marked with
`X-Imbue-Impersonate` must arrive with the ClientHello that
`curl-impersonate --impersonate chrome150` sends when run directly, and
with Chrome's `User-Agent` and `sec-ch-ua`. An unmarked one must arrive
with the system curl's ClientHello. Neither may carry
`X-Imbue-Impersonate` or `X-Latchkey-Matched-Service`, and both must
carry the credential latchkey stored.

`integration.yml` runs it with `latchkey@latest` from npm on every push
and PR, and every day, so a latchkey release that changes how it invokes
curl fails it without anyone updating a version here. A failed daily run
opens an issue. To run it locally:

```sh
mkdir /tmp/shims
cp latchkey-curl-router/target/release/latchkey-curl-router /tmp/shims/
cp <a release's curl-impersonate> /tmp/shims/
cd integration
SHIMS_DIR=/tmp/shims LATCHKEY=$(command -v latchkey) go test -v ./...
```

## Where the impersonating curl comes from

**We build it from source, in our own CI, and pin what we built.**
Upstream publishes prebuilt binaries, and they are fine, but there is
no attestation tying those bytes to the source, and this binary is the
last process to hold a user's session cookie before it leaves the
machine. Building it ourselves makes every byte traceable to a commit
we named and a run whose log we own. It is also cheap: about two
minutes per leg, from a clean tree, with distro compilers.

The pieces, in the order they run:

1. `curl-impersonate/pin.env` names the upstream tag **and commit**
   (the tag alone can move).
2. `release.yml` clones that commit on each of seven runners and runs
   `curl-impersonate/build.sh`: upstream's CMake build plus our flags.
   The musl legs run the same script inside an `alpine:3.21` container.
   The Windows leg runs it in Git Bash, and there it runs upstream's own
   `win/build.bat`, as upstream's CI does.
   Upstream's CMake fetches curl, BoringSSL, nghttp2, nghttp3, ngtcp2,
   brotli, zstd, zlib and c-ares by URL **with a pinned sha256 each**.
   The tools the build runs are pinned as far as they can be; see
   "What the build runs with" below.
3. The same job builds the router with cargo and stages both binaries,
   with the license notices of everything linked into the impersonator,
   as `latchkey-curl-shims-<triple>.tar.gz`. On a `v*` tag the tarballs are
   published as a GitHub release with a `SHA256SUMS`; a
   `workflow_dispatch` run only uploads them as workflow artifacts.

Every tarball, and the two binaries inside it, carries a build
provenance attestation: a [SLSA](https://slsa.dev) statement that the
job signs through Sigstore with its GitHub OIDC identity and that
GitHub stores with this repo. It ties the file's digest to this
workflow, the commit it ran at and the run that produced it, so a
tarball someone hands you can be checked against GitHub rather than
trusted:

```sh
gh attestation verify latchkey-curl-shims-aarch64-apple-darwin.tar.gz -R imbue-ai/latchkey-curl-shims \
    --source-ref refs/tags/v0.8.1
```

Always pass `--source-ref` with the tag you mean. Without it the command
also accepts an attestation from a `workflow_dispatch` run of any
branch, whose `release.yml` may not be the one on `main`.

The same command works on an extracted `latchkey-curl-router` or
`curl-impersonate`. The build job verifies its own attestations right
after signing and the publish job verifies every tarball again before
creating the release, so a release exists only if the check passes.
Each tarball's `SOURCE` file names this repo's commit, the upstream
curl-impersonate commit and the CVEs whose fixes we backported, as plain
text, for readers without `gh`.

The seven triples: `aarch64-apple-darwin`, `x86_64-apple-darwin`,
`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`,
`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`,
`x86_64-pc-windows-msvc`. The musl tarballs are fully static and run on
any Linux; the Windows binaries link the C runtime statically and need
no Visual C++ redistributable.

Each leg also runs the staged router the way latchkey does: a request
marked with `X-Imbue-Impersonate` must present Chrome's fingerprint, and
an unmarked one, sent to the system curl, must not.

`build.sh` runs by hand too (`build.sh <triple> <upstream checkout> <out
dir>`; a mac leg takes about two minutes and needs cmake and ninja,
which `curl-impersonate/install-build-tools.sh` installs at the pinned
versions).

Three build choices worth knowing about:

- **IDN is off** (`-DUSE_LIBIDN2=OFF`). We never fetch an
  internationalized hostname, and libidn2 is LGPL, the one component in
  upstream's own Linux builds that would have kept an MIT release from
  being clean.
- **The musl legs use wrapper compilers**, `curl-impersonate/cc-static-cxx`
  and `c++-static`, which make every executable link static. Upstream's
  CMake hands its sub-builds the compilers but no linker flags, so the
  wrappers are what make curl's link static. They leave `-shared` links
  alone: upstream also builds a shared libcurl, and `-static` on a
  shared link fails on x86_64. The C wrapper also appends `-lstdc++`:
  BoringSSL is C++, curl is C, and upstream's CMake puts the C++ runtime
  *before* the objects, which is fine for a shared libstdc++ and fatal
  for a static one. Upstream builds its musl legs with zig, whose driver
  orders the runtime itself; we prefer the distro gcc.
- **Names are resolved by c-ares** (from upstream v2.3.0; upstream has
  no option to turn it off). c-ares reads the DNS servers from the
  system's configuration and asks them itself rather than calling
  `getaddrinfo`, and with ECH on it also asks for each host's HTTPS
  record, as Chrome does. A name only the system resolver can answer
  (mDNS, or a VPN's per-domain resolver on macOS) may not resolve.

Linux binaries read the host's CA store (`/etc/ssl/certs`), the way the
system curl does; `SSL_CERT_FILE` overrides it. macOS binaries use the
system trust store through Apple's Security framework, and Windows
binaries the Windows certificate store.

**The musl legs are meant to be reproducible.** At upstream v2.2.2 the
`aarch64-unknown-linux-musl` binary built on a GitHub arm64 runner was
byte-for-byte identical to one built the same way in Docker on a Mac.
From v2.3.0 the binary also reports a version and a build date, which
`build.sh` takes from `pin.env` and from the upstream commit's time
(`SOURCE_DATE_EPOCH`) rather than from git and the clock, so the same
should hold; it has not been checked again since. To check a release:

```sh
. curl-impersonate/pin.env
git clone --depth 1 --branch "$UPSTREAM_TAG" https://github.com/lexiforest/curl-impersonate.git upstream
docker run --rm -v "$PWD:/work" -w /work -e UPSTREAM_COMMIT \
    -e SOURCE_DATE_EPOCH="$(git -C upstream log -1 --format=%ct)" \
    "$(grep -o 'alpine:3.21@sha256:[0-9a-f]*' .github/workflows/release.yml)" sh -c '
    apk add --no-cache bash ninja cmake make patch linux-headers build-base perl file tar >/dev/null
    curl-impersonate/build.sh aarch64-unknown-linux-musl upstream out'
sha256sum out/curl-impersonate-aarch64-unknown-linux-musl/curl-impersonate   # compare with the release's
```

### What the build runs with

| piece | pinned by |
|---|---|
| upstream source and its dependencies | `pin.env` (tag and commit); upstream's `URL_HASH` per tarball |
| Rust toolchain | `rust-toolchain.toml`; crates by `Cargo.lock`, built `--locked` |
| GitHub Actions | commit SHA |
| runner images | name and version (`ubuntu-24.04`, `macos-26`, `macos-15-intel`, `windows-2022`), never `-latest` |
| CMake and ninja (darwin, linux-gnu) | version and sha256 in `curl-impersonate/install-build-tools.sh` |
| NASM (windows) | version and sha256 in `curl-impersonate/install-build-tools.sh` |
| CMake, ninja and C compiler, windows | **not pinned beyond the runner image**: the Visual Studio `windows-2022` carries, whose `vcvars` upstream's `win/build.bat` calls; it puts that Visual Studio's CMake, ninja and `clang-cl` first on `PATH` |
| the container images (linux-gnu, linux-musl) | `ubuntu:24.04` and `alpine:3.21`, each by the digest of its multi-platform index in `release.yml` |
| C compiler, linux-gnu | gcc and the rest of build-essential from one snapshot of Ubuntu's archive, the stamp in `curl-impersonate/install-ubuntu-packages.sh` |
| C compiler, darwin | `XCODE_VERSION` in `release.yml`, an Xcode both macOS runner images carry; the deployment target is macOS 11.0 |
| C compiler and packages, linux-musl | **not pinned**: whatever Alpine 3.21's signed index serves that day. Alpine keeps no snapshots, and a stable branch keeps only the newest build of each package |
| the router's linker | **not pinned**: the runner image's, on the host |

A new Alpine package can therefore move the bytes of a musl leg. When
GitHub drops the pinned Xcode from an image, the darwin legs fail and
say which Xcodes the image has.

## Known vulnerabilities

`vulnerabilities.yml` runs two checks every day, and on any change to
`pin.env`, `Cargo.lock` or the list below:

1. `scripts/check_upstream.py` reads the version of every library the
   pinned curl-impersonate fetches (curl, brotli, nghttp2, ngtcp2,
   nghttp3, zlib, zstd, c-ares) from upstream's `CMakeLists.txt` at the
   pinned commit, and looks each one up in curl's own `vuln.json`, in
   NVD by CPE product and in OSV by repository. NVD is asked for every
   CVE of the product, and the check itself decides, from each CVE's CPE
   matches, whether it covers the version: NVD's own version match
   returns a CVE naming one exact version for every version. Its tests:
   `python3 -I -m unittest discover -s scripts`. It fails on any
   vulnerability one of them reports that `curl-impersonate/backports/`
   does not fix and
   `curl-impersonate/accepted-vulnerabilities.txt` does not accept, on
   an upstream release newer than the pin that has been out for 30
   days, and on any source it could not read. BoringSSL has no releases
   to look up and is not checked.
2. `cargo audit` checks the router's `Cargo.lock` against RustSec.

A failed daily run opens an issue. `release.yml` runs the first check
before it publishes, so no release ships a vulnerability nobody has
accepted. To run it by hand: `python3 -I scripts/check_upstream.py
--skip-release-check`.

Each accepted line names the vulnerability, the library, a date and why
it does not apply or is tolerated for now. On its date the line stops
counting and the check fails again, so the decision is made afresh.

To check a release rather than this checkout, pass the `SOURCE` file from
its tarball: `--source SOURCE`. The upstream commit and the backports are
then the ones that release was built with, so a fix added here since does
not hide that the release lacks it.

### Backported fixes

curl publishes a fix and its advisory together, in a new curl release, and
upstream curl-impersonate takes days or weeks to move its patch to that
release. Until it does, `curl-impersonate/backports/` carries curl's own
fixes for the code this build compiles. `build.sh` appends them to
upstream's `patches/curl.patch` in file name order.

To add one, put curl's fix commit, `lib/`, `src/` and `include/` only, in
`backports/<order>-<CVE>.patch`. Its first line must be
`latchkey-curl-shims backport: <CVE>`, and the lines after it say which
commit it is and what had to change to fit. A vulnerability in code the
build leaves out (another TLS library, libssh2) goes in
`accepted-vulnerabilities.txt` instead.

## Bumping the upstream pin

Chrome moves, and a stale profile eventually stops being camouflage.
When upstream tags a version with a newer `chromeNNN`:

1. **Read the delta.** The whole difference between this binary and
   stock curl + BoringSSL is `patches/` in the upstream repo. Diff those
   between the old and new tags. `boringssl.patch` is the one to read
   line by line: it is under a thousand lines, almost all in `ssl/`
   (extension order, GREASE, cipher lists), and anything under `crypto/`
   deserves a hard look. `curl.patch` is larger, but most of it is the
   profile table in `lib/impersonate.c`. Diff `CMakeLists.txt` too: a
   dependency added there (c-ares in v2.3.0) needs its license copied
   in `build.sh`, and a change to what it passes to curl's own build can
   break the musl legs' static link.
2. Edit `curl-impersonate/pin.env`: new `UPSTREAM_TAG` and
   `UPSTREAM_COMMIT`. If the new tag bundles a newer curl, delete the
   `backports/` patches and the accepted lines which that curl fixes; a
   patch left behind fails the build.
3. Bump `DEFAULT_PROFILE` in `latchkey-curl-router/src/main.rs` if the point was a newer
   Chrome, and the JA4 in `release.yml`'s smoke test: load
   `https://tls.browserleaks.com/json` in Chrome and compare with what
   `curl-impersonate --impersonate chromeNNN` gets from the
   same URL. JA4 is stable across handshakes (JA3 is not, because Chrome
   shuffles extension order); the `akamai_hash` is the HTTP/2
   fingerprint and should match too.
4. Run `release.yml` by hand against the branch (`gh workflow run
   release.yml --ref <branch>`) and check every leg builds.
5. Bump the version in `Cargo.toml`, merge, and tag `v<version>`. The
   release job refuses a tag that disagrees with `Cargo.toml` and a
   release that already exists.

A change to the router alone is released the same way, from step 5.
