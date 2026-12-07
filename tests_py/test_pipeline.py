import sys
import pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "pipeline"))

import extract  # noqa: E402
import fetch  # noqa: E402


def test_nvd_mirror_path():
    url = fetch.nvd_path("CVE-2021-44228")
    assert url.endswith("/CVE-2021/CVE-2021-442xx/CVE-2021-44228.json")
    assert fetch.NVD_COMMIT in url


def test_nvd_mirror_path_for_long_ids():
    assert fetch.nvd_path("CVE-2024-123456").endswith("/CVE-2024/CVE-2024-1234xx/CVE-2024-123456.json")


def test_cvss_prefers_nvd_primary_v31():
    metrics = {
        "cvssMetricV31": [
            {"type": "Secondary", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}},
            {"type": "Primary", "cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}},
        ],
        "cvssMetricV30": [{"type": "Primary", "cvssData": {"baseScore": 5.0, "baseSeverity": "MEDIUM"}}],
    }
    assert extract._cvss(metrics) == ("7.5", "HIGH", "Primary")


def test_cvss_falls_back_to_v30_then_nothing():
    assert extract._cvss({"cvssMetricV30": [{"type": "Secondary", "cvssData": {"baseScore": 6.1, "baseSeverity": "MEDIUM"}}]})[0] == "6.1"
    assert extract._cvss({}) == ("", "", "")
