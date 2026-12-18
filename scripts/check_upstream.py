#!/usr/bin/env python3
"""Report known vulnerabilities in what the pinned curl-impersonate bundles.

Reads the upstream tag and commit from curl-impersonate/pin.env, reads the
version of every library upstream's CMakeLists.txt fetches at that commit,
and asks three sources which published vulnerabilities affect each version:
curl's own vuln.json (for curl), NVD by CPE product, and OSV by repository.
A vulnerability any one of them reports is a finding unless
curl-impersonate/backports/ holds its fix, or
curl-impersonate/accepted-vulnerabilities.txt names it, with a reason and
an expiry date. Also reports an upstream release newer than the pin that
has been out longer than the grace period.

With `--source`, checks an existing release instead: the upstream commit and
the backports come from the SOURCE file in its tarball, since this checkout
may hold a fix that release was built without.

Exit status: 0 with no findings, 1 with findings, 2 when a source could not
be read (a lookup that failed is never reported as "nothing found").

Standard library only; run it as `python3 -I scripts/check_upstream.py`.
"""

import argparse
import datetime
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

UPSTREAM_REPO = "lexiforest/curl-impersonate"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_URL = "https://api.osv.dev/v1/query"
CURL_VULN_URL = "https://curl.se/docs/vuln.json"
# NVD allows five requests in 30 seconds without a key.
NVD_PAUSE_SECONDS = 6.5
NEWER_RELEASE_GRACE_DAYS = 30


# Each bundled library: the CMake variable upstream pins it with, the NVD
# CPE vendor:product it is published under (None where NVD lists none), and
# its repository as OSV names it.
LIBRARIES = [
    ("curl", "CURL_VERSION", None, "github.com/curl/curl"),
    ("brotli", "BROTLI_VERSION", "google:brotli", "github.com/google/brotli"),
    ("nghttp2", "NGHTTP2_VERSION", "nghttp2:nghttp2", "github.com/nghttp2/nghttp2"),
    ("ngtcp2", "NGTCP2_VERSION", "tatsuhiro-t:ngtcp2", "github.com/ngtcp2/ngtcp2"),
    ("nghttp3", "NGHTTP3_VERSION", None, "github.com/ngtcp2/nghttp3"),
    ("zlib", "ZLIB_VERSION", "zlib:zlib", "github.com/madler/zlib"),
    ("zstd", "ZSTD_VERSION", "facebook:zstandard", "github.com/facebook/zstd"),
    ("c-ares", "CARES_VERSION", "c-ares_project:c-ares", "github.com/c-ares/c-ares"),
]


class SourceError(Exception):
    pass


def fetch(url, data=None, headers=None):
    request = urllib.request.Request(url, data=data, headers=headers or {})
    request.add_header("User-Agent", "latchkey-curl-shims-check-upstream")
    for attempt in range(4):
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return response.read()
        except (urllib.error.URLError, TimeoutError) as err:
            retryable = not isinstance(err, urllib.error.HTTPError) or err.code in (403, 429, 500, 502, 503, 504)
            if not retryable or attempt == 3:
                raise SourceError(f"{url}: {err}") from err
            time.sleep(10 * (attempt + 1))
    raise AssertionError("unreachable")


def fetch_json(url, data=None, headers=None):
    return json.loads(fetch(url, data, headers))


def read_pin(path):
    pin = {}
    with open(path) as file:
        for line in file:
            match = re.match(r"^([A-Z_]+)=(\S+)$", line.strip())
            if match:
                pin[match.group(1)] = match.group(2)
    return pin["UPSTREAM_TAG"], pin["UPSTREAM_COMMIT"]


def upstream_versions(commit):
    url = f"https://raw.githubusercontent.com/{UPSTREAM_REPO}/{commit}/CMakeLists.txt"
    text = fetch(url).decode()
    pinned = dict(re.findall(r'^set\(([A-Z0-9_]+) "([^"]*)"\)', text, re.MULTILINE))
    if "CURL_VERSION" not in pinned:
        raise SourceError(f"upstream CMakeLists.txt at {commit} sets no CURL_VERSION")
    versions = {}
    for name, variable, _, _ in LIBRARIES:
        if variable not in pinned:
            continue
        value = pinned[variable]
        if name == "curl":
            value = value.removeprefix("curl-").replace("_", ".")
        versions[name] = value
    unknown = sorted(
        variable
        for variable in pinned
        if variable.endswith("_VERSION")
        and variable not in {v for _, v, _, _ in LIBRARIES}
        and variable != "CMAKE_OSX_DEPLOYMENT_TARGET"
    )
    return versions, pinned.get("BORINGSSL_COMMIT"), unknown


def version_tuple(version):
    """The numbers in `version`, less trailing zeros, so 1.4 and 1.4.0 are equal."""
    parts = [int(part) for part in re.findall(r"\d+", version)]
    while parts and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def in_osv_ranges(version, ranges):
    """Whether `version` falls in OSV-style SEMVER/ECOSYSTEM ranges."""
    wanted = version_tuple(version)
    for range_ in ranges:
        if range_.get("type") not in ("SEMVER", "ECOSYSTEM"):
            continue
        introduced = None
        for event in range_.get("events", []):
            if "introduced" in event:
                introduced = version_tuple(event["introduced"]) if event["introduced"] != "0" else ()
            elif "fixed" in event and introduced is not None:
                if introduced <= wanted < version_tuple(event["fixed"]):
                    return True
                introduced = None
            elif "last_affected" in event and introduced is not None:
                if introduced <= wanted <= version_tuple(event["last_affected"]):
                    return True
                introduced = None
        if introduced is not None and introduced <= wanted:
            return True
    return False


def cve_ids(entry):
    """The CVE ids an OSV entry stands for, or its own id when it has none."""
    ids = {entry["id"], *entry.get("aliases", [])}
    cves = {i for i in ids if i.startswith("CVE-")}
    cves |= {i.removeprefix("CURL-") for i in ids if i.startswith("CURL-CVE-")}
    return cves or {entry["id"]}


def curl_findings(version):
    found = {}
    for entry in fetch_json(CURL_VULN_URL):
        for affected in entry.get("affected", []):
            if version in affected.get("versions", []) or in_osv_ranges(version, affected.get("ranges", [])):
                for cve in cve_ids(entry):
                    found[cve] = entry.get("summary", "")
    return found


def cpe_match_covers(cpe_match, cpe_product, version):
    """Whether one of an NVD record's `cpeMatch` entries says `version` of
    `cpe_product` (vendor:product) is vulnerable: an exact version must
    equal it, and `*` must hold it within the entry's `versionStart*` and
    `versionEnd*` bounds."""
    if not cpe_match.get("vulnerable"):
        return False
    fields = re.split(r"(?<!\\):", cpe_match["criteria"])
    if len(fields) < 7 or fields[2] != "a" or f"{fields[3]}:{fields[4]}" != cpe_product:
        return False
    cpe_version, update = fields[5], fields[6]
    wanted = version_tuple(version)
    if cpe_version != "*":
        return update in ("*", "-") and version_tuple(cpe_version) == wanted
    bounds = [
        ("versionStartIncluding", lambda bound: bound <= wanted),
        ("versionStartExcluding", lambda bound: bound < wanted),
        ("versionEndIncluding", lambda bound: wanted <= bound),
        ("versionEndExcluding", lambda bound: wanted < bound),
    ]
    return all(test(version_tuple(cpe_match[key])) for key, test in bounds if key in cpe_match)


def nvd_affects(cve, cpe_product, version):
    return any(
        cpe_match_covers(cpe_match, cpe_product, version)
        for configuration in cve.get("configurations", [])
        for node in configuration.get("nodes", [])
        for cpe_match in node.get("cpeMatch", [])
    )


def nvd_findings(cpe_product, version):
    """The CVEs NVD lists for the product whose own CPE matches cover
    `version`. The match is made here, not by putting the version in
    `virtualMatchString`: NVD then returns a CVE that names one exact
    version for every version (zlib 1.1.4's for zlib 1.4)."""
    product_url = f"https://services.nvd.nist.gov/rest/json/cpes/2.0?cpeMatchString=cpe:2.3:a:{cpe_product}&resultsPerPage=1"
    if fetch_json(product_url)["totalResults"] == 0:
        raise SourceError(f"NVD lists no product {cpe_product}: the name in LIBRARIES is wrong")
    time.sleep(NVD_PAUSE_SECONDS)
    cves = []
    while True:
        result = fetch_json(f"{NVD_URL}?virtualMatchString=cpe:2.3:a:{cpe_product}&startIndex={len(cves)}")
        time.sleep(NVD_PAUSE_SECONDS)
        page = [item["cve"] for item in result.get("vulnerabilities", [])]
        cves += page
        if not page or len(cves) >= result["totalResults"]:
            break
    if len(cves) < result["totalResults"]:
        raise SourceError(f"NVD said {cpe_product} has {result['totalResults']} CVEs and returned {len(cves)}")
    found = {}
    for cve in cves:
        if nvd_affects(cve, cpe_product, version):
            description = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
            found[cve["id"]] = description.split(". ")[0]
    return found


def osv_findings(repository, version):
    body = json.dumps({"package": {"name": repository}, "version": version}).encode()
    result = fetch_json(OSV_URL, data=body, headers={"Content-Type": "application/json"})
    found = {}
    for entry in result.get("vulns", []):
        for cve in cve_ids(entry):
            found.setdefault(cve, entry.get("summary", ""))
    return found


def read_accepted(path, today):
    """`<id> <library> <until YYYY-MM-DD> <reason>`, one a line; `#` comments."""
    accepted = {}
    if not os.path.exists(path):
        return accepted
    with open(path) as file:
        for number, line in enumerate(file, 1):
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split(None, 3)
            if len(parts) < 4:
                raise SystemExit(f"{path}:{number}: want `<id> <library> <until> <reason>`")
            vuln_id, library, until, reason = parts
            if datetime.date.fromisoformat(until) >= today:
                accepted[(vuln_id, library)] = (until, reason)
    return accepted


def read_backports(directory):
    """The curl CVEs `directory` holds a fix for: `<order>-<CVE>.patch`."""
    if not os.path.isdir(directory):
        return set()
    cves = set()
    for name in sorted(os.listdir(directory)):
        match = re.fullmatch(r"\d+-(CVE-\d+-\d+)\.patch", name)
        if not match:
            raise SystemExit(f"{directory}/{name}: want `<order>-<CVE>.patch`")
        cves.add(match.group(1))
    return cves


def read_source(path):
    """The upstream commit and the backported curl CVEs a release's SOURCE names."""
    with open(path) as file:
        text = file.read()
    commit = re.search(r"^lexiforest/curl-impersonate ([0-9a-f]{40})$", text, re.MULTILINE)
    if not commit:
        raise SystemExit(f"{path}: names no lexiforest/curl-impersonate commit")
    return commit.group(1), set(re.findall(r"^backported to curl: (CVE-\d+-\d+)$", text, re.MULTILINE))


def newer_release(tag, token):
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    latest = fetch_json(f"https://api.github.com/repos/{UPSTREAM_REPO}/releases/latest", headers=headers)
    if latest["tag_name"] == tag:
        return None
    published = datetime.datetime.fromisoformat(latest["published_at"].replace("Z", "+00:00"))
    age = datetime.datetime.now(datetime.timezone.utc) - published
    if age.days < NEWER_RELEASE_GRACE_DAYS:
        return None
    return f"upstream released {latest['tag_name']} {age.days} days ago; the pin is {tag}"


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--pin", default="curl-impersonate/pin.env")
    parser.add_argument("--accepted", default="curl-impersonate/accepted-vulnerabilities.txt")
    parser.add_argument("--backports", default="curl-impersonate/backports")
    which = parser.add_mutually_exclusive_group()
    which.add_argument("--upstream-commit", help="check this commit instead of the pin's")
    which.add_argument("--source", help="check the release this SOURCE file came from instead of the pin")
    parser.add_argument("--skip-release-check", action="store_true")
    args = parser.parse_args()

    if args.source:
        commit, backports = read_source(args.source)
        tag = "(from SOURCE)"
    else:
        tag, commit = read_pin(args.pin)
        commit = args.upstream_commit or commit
        backports = read_backports(args.backports)
    today = datetime.date.today()
    accepted = read_accepted(args.accepted, today)

    lines = [f"Upstream curl-impersonate {tag} at `{commit}`.", ""]
    findings = []
    try:
        versions, boringssl, unknown = upstream_versions(commit)
        for name, _, cpe_product, repository in LIBRARIES:
            version = versions.get(name)
            if version is None:
                lines.append(f"- {name}: not bundled at this commit")
                continue
            found = {}
            if name == "curl":
                found.update(curl_findings(version))
            if cpe_product:
                for vuln_id, summary in nvd_findings(cpe_product, version).items():
                    found.setdefault(vuln_id, summary)
            for vuln_id, summary in osv_findings(repository, version).items():
                found.setdefault(vuln_id, summary)
            fixed = backports & found.keys() if name == "curl" else set()
            open_ids = sorted(i for i in found if i not in fixed and (i, name) not in accepted)
            lines.append(f"- **{name} {version}**: {len(found)} known, {len(fixed)} fixed by a backport, {len(open_ids)} not accepted")
            for vuln_id in sorted(found):
                until, reason = accepted.get((vuln_id, name), (None, None))
                note = f" (accepted until {until}: {reason})" if until else ""
                if vuln_id in fixed:
                    note = " (fixed by our backport)"
                lines.append(f"  - {vuln_id}: {found[vuln_id]}{note}")
            findings += [f"{name} {version}: {vuln_id}" for vuln_id in open_ids]
        lines.append(f"- BoringSSL `{boringssl}`: no releases to look up; not checked here")
        for variable in unknown:
            findings.append(f"upstream pins {variable}, which this check does not know: add it to LIBRARIES")
        if not args.source and not args.skip_release_check:
            behind = newer_release(tag, os.environ.get("GITHUB_TOKEN"))
            if behind:
                findings.append(behind)
    except SourceError as err:
        print(f"check_upstream: a source could not be read, so nothing is known: {err}", file=sys.stderr)
        return 2

    print("\n".join(lines))
    print()
    if findings:
        print("Findings:")
        print("\n".join(f"- {finding}" for finding in findings))
        return 1
    print("No findings.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
