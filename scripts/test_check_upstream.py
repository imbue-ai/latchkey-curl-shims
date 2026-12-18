"""Tests for check_upstream.py: its version matching, on NVD and OSV records
shaped as those services return them, and which fixes it takes as backported.
No network.

    python3 -I -m unittest discover -s scripts
"""

import contextlib
import io
import pathlib
import tempfile
import unittest
from unittest import mock

import check_upstream


def match(criteria, vulnerable=True, **bounds):
    return {"vulnerable": vulnerable, "criteria": criteria, **bounds}


def record(cve_id, *matches):
    """An NVD CVE as `/rest/json/cves/2.0` returns it, cut to what is read."""
    return {
        "cve": {
            "id": cve_id,
            "descriptions": [{"lang": "en", "value": f"{cve_id} description. More."}],
            "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": list(matches)}]}],
        }
    }


# From NVD, December 2026: CVEs each naming exact versions, which NVD's
# `virtualMatchString` returned for every version of the product.
ZLIB_EXACT = [
    record("CVE-2003-0107", match("cpe:2.3:a:zlib:zlib:1.1.4:*:*:*:*:*:*:*")),
    record("CVE-2004-0797", match("cpe:2.3:a:zlib:zlib:1.2.1:*:*:*:*:*:*:*")),
    record(
        "CVE-2005-2096",
        match("cpe:2.3:a:zlib:zlib:1.2.0:*:*:*:*:*:*:*"),
        match("cpe:2.3:a:zlib:zlib:1.2.1:*:*:*:*:*:*:*"),
        match("cpe:2.3:a:zlib:zlib:1.2.2:*:*:*:*:*:*:*"),
    ),
    record("CVE-2005-1849", match("cpe:2.3:a:zlib:zlib:1.2.2:*:*:*:*:*:*:*")),
]
ZLIB_RANGES = [
    record("CVE-2002-0059", match("cpe:2.3:a:zlib:zlib:*:*:*:*:*:*:*:*", versionEndIncluding="1.1.3")),
    record(
        "CVE-2018-25032",
        match("cpe:2.3:a:zlib:zlib:*:*:*:*:*:*:*:*", versionStartIncluding="1.2.2.2", versionEndExcluding="1.2.12"),
    ),
    record("CVE-2022-37434", match("cpe:2.3:a:zlib:zlib:*:*:*:*:*:*:*:*", versionEndIncluding="1.2.12")),
    record("CVE-2023-45853", match("cpe:2.3:a:zlib:zlib:*:*:*:*:*:*:*:*", versionEndExcluding="1.3.1")),
    record("CVE-2026-22184", match("cpe:2.3:a:zlib:zlib:*:*:*:*:*:*:*:*", versionEndIncluding="1.3.1.2")),
    record(
        "CVE-2026-27171",
        match("cpe:2.3:a:zlib:zlib:*:*:*:*:*:*:*:*", versionStartIncluding="1.2.12", versionEndExcluding="1.3.2"),
    ),
    # Listed under zlib, but the vulnerable software is curl.
    record(
        "CVE-2025-0725",
        match("cpe:2.3:a:haxx:libcurl:*:*:*:*:*:*:*:*", versionStartIncluding="7.10.5", versionEndExcluding="8.12.0"),
        match("cpe:2.3:a:zlib:zlib:*:*:*:*:*:*:*:*", vulnerable=False, versionEndExcluding="1.2.0.4"),
    ),
]
ZSTD = [record("CVE-2022-4899", match("cpe:2.3:a:facebook:zstandard:1.4.10:*:*:*:*:*:*:*"))]
CARES = [
    record(
        "CVE-2016-5180",
        *(match(f"cpe:2.3:a:c-ares:c-ares:{v}:*:*:*:*:*:*:*") for v in ("1.0.0", "1.9.1", "1.10.0")),
        match("cpe:2.3:a:c-ares_project:c-ares:1.11.0:*:*:*:*:*:*:*"),
        match("cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", versionStartIncluding="4.0.0", versionEndExcluding="4.6.1"),
    ),
    record(
        "CVE-2017-1000381",
        match("cpe:2.3:a:c-ares:c-ares:1.12.0:*:*:*:*:*:*:*"),
        match("cpe:2.3:a:c-ares_project:c-ares:1.11.0:rc1:*:*:*:*:*:*"),
    ),
    record("CVE-2023-31124", match("cpe:2.3:a:c-ares_project:c-ares:*:*:*:*:*:*:*:*", versionEndExcluding="1.19.1")),
]
# Google's brotli is fixed in 1.2.1; the Go port, andybalholm:brotli, in 1.2.7.
BROTLI = [
    record(
        "CVE-2026-111497",
        match(
            "cpe:2.3:a:google:brotli:*:*:*:*:*:-:*:*", versionStartIncluding="1.2.0", versionEndExcluding="1.2.1"
        ),
        match("cpe:2.3:a:andybalholm:brotli:*:*:*:*:*:go:*:*", versionEndExcluding="1.2.7"),
    ),
]


def nvd_findings(product, version, records):
    """`check_upstream.nvd_findings` with NVD answering every CVE query with `records`."""

    def fetch_json(url, data=None, headers=None):
        if "/cpes/2.0" in url:
            return {"totalResults": 1}
        return {"totalResults": len(records), "startIndex": 0, "vulnerabilities": records}

    with mock.patch.object(check_upstream, "fetch_json", fetch_json), mock.patch.object(check_upstream.time, "sleep"):
        return set(check_upstream.nvd_findings(product, version))


class NvdFindingsTest(unittest.TestCase):
    def test_an_exact_version_matches_only_itself(self):
        """The CVEs that kept the check red from 2026-12-10: NVD returned
        them for zlib 1.4, zstd 1.6.0 and c-ares 1.34.9."""
        self.assertEqual(nvd_findings("zlib:zlib", "1.4", ZLIB_EXACT), set())
        self.assertEqual(nvd_findings("facebook:zstandard", "1.6.0", ZSTD), set())
        self.assertEqual(nvd_findings("c-ares_project:c-ares", "1.34.9", CARES), set())

    def test_an_exact_version_matches_the_version_it_names(self):
        self.assertEqual(nvd_findings("zlib:zlib", "1.2.1", ZLIB_EXACT), {"CVE-2004-0797", "CVE-2005-2096"})
        self.assertEqual(nvd_findings("facebook:zstandard", "1.4.10", ZSTD), {"CVE-2022-4899"})

    def test_another_vendors_product_of_the_same_name_does_not_match(self):
        self.assertEqual(nvd_findings("google:brotli", "1.2.1", BROTLI), set())
        self.assertEqual(nvd_findings("google:brotli", "1.2.0", BROTLI), {"CVE-2026-111497"})
        self.assertEqual(nvd_findings("c-ares_project:c-ares", "1.9.1", CARES), {"CVE-2023-31124"})

    def test_a_prerelease_does_not_match_its_release(self):
        self.assertEqual(nvd_findings("c-ares_project:c-ares", "1.11.0", CARES), {"CVE-2016-5180", "CVE-2023-31124"})

    def test_a_range_matches_by_its_bounds(self):
        self.assertEqual(
            nvd_findings("zlib:zlib", "1.2.11", ZLIB_RANGES),
            {"CVE-2018-25032", "CVE-2022-37434", "CVE-2023-45853", "CVE-2026-22184"},
        )
        self.assertEqual(
            nvd_findings("zlib:zlib", "1.3.1", ZLIB_RANGES), {"CVE-2026-22184", "CVE-2026-27171"}
        )
        self.assertEqual(nvd_findings("zlib:zlib", "1.4", ZLIB_RANGES), set())
        self.assertEqual(nvd_findings("c-ares_project:c-ares", "1.19.0", CARES), {"CVE-2023-31124"})
        self.assertEqual(nvd_findings("c-ares_project:c-ares", "1.19.1", CARES), set())

    def test_a_trailing_zero_does_not_move_a_bound(self):
        found = nvd_findings("zlib:zlib", "1.2.12.0", ZLIB_RANGES)
        self.assertIn("CVE-2022-37434", found)
        self.assertNotIn("CVE-2018-25032", found)

    def test_a_match_that_is_not_vulnerable_is_not_a_finding(self):
        self.assertNotIn("CVE-2025-0725", nvd_findings("zlib:zlib", "1.2.0", ZLIB_RANGES))

    def test_a_product_with_no_version_or_bounds_is_every_version(self):
        records = [record("CVE-0000-0001", match("cpe:2.3:a:zlib:zlib:*:*:*:*:*:*:*:*"))]
        self.assertEqual(nvd_findings("zlib:zlib", "9.9", records), {"CVE-0000-0001"})


class OsvRangesTest(unittest.TestCase):
    def test_a_trailing_zero_does_not_move_a_bound(self):
        ranges = [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.4.0"}]}]
        self.assertFalse(check_upstream.in_osv_ranges("1.4", ranges))
        self.assertTrue(check_upstream.in_osv_ranges("1.3.9", ranges))


COMMIT = "0" * 40


class BackportsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)
        (self.dir / "pin.env").write_text(f"UPSTREAM_TAG=v1\nUPSTREAM_COMMIT={COMMIT}\n")
        (self.dir / "accepted.txt").write_text("")
        (self.dir / "backports").mkdir()
        (self.dir / "backports" / "01-CVE-0000-0001.patch").write_text("")

    def check(self, *args, found=("CVE-0000-0001",), library="curl"):
        """`main`'s exit status and report, with `library` bundled and `found` known for it."""
        known = {cve: "a bug" for cve in found}
        argv = ["check_upstream", "--pin", f"{self.dir}/pin.env", "--accepted", f"{self.dir}/accepted.txt"]
        argv += ["--backports", f"{self.dir}/backports", "--skip-release-check", *args]
        out = io.StringIO()
        with (
            mock.patch.object(check_upstream, "upstream_versions", lambda commit: ({library: "1.0"}, "", [])),
            mock.patch.object(check_upstream, "curl_findings", lambda version: known),
            mock.patch.object(check_upstream, "nvd_findings", lambda product, version: {}),
            mock.patch.object(check_upstream, "osv_findings", lambda repository, version: known),
            mock.patch("sys.argv", argv),
            contextlib.redirect_stdout(out),
        ):
            return check_upstream.main(), out.getvalue()

    def source(self, *lines):
        path = self.dir / "SOURCE"
        path.write_text("\n".join([f"lexiforest/curl-impersonate {COMMIT}", *lines, "built by someone", ""]))
        return str(path)

    def test_a_backported_fix_is_not_a_finding(self):
        status, report = self.check()
        self.assertEqual(status, 0, report)
        self.assertIn("fixed by our backport", report)

    def test_another_cve_is_still_a_finding(self):
        status, report = self.check(found=("CVE-0000-0001", "CVE-0000-0002"))
        self.assertEqual(status, 1)
        self.assertIn("- curl 1.0: CVE-0000-0002", report)
        self.assertNotIn("- curl 1.0: CVE-0000-0001", report)

    def test_a_curl_backport_does_not_cover_another_library(self):
        self.assertEqual(self.check(library="zlib")[0], 1)

    def test_a_release_built_without_the_backport_is_a_finding(self):
        """This checkout holds the patch, but the release being checked predates it."""
        self.assertEqual(self.check("--source", self.source())[0], 1)

    def test_a_release_built_with_the_backport_is_not(self):
        status, report = self.check("--source", self.source("backported to curl: CVE-0000-0001"))
        self.assertEqual(status, 0, report)

    def test_a_patch_that_names_no_cve_is_refused(self):
        (self.dir / "backports" / "fix.patch").write_text("")
        with self.assertRaises(SystemExit):
            self.check()


if __name__ == "__main__":
    unittest.main()
