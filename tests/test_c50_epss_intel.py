"""C50 EPSS 利用概率同步、合并与情报排序权重回归。"""
from __future__ import annotations

from app.fusion import config, vulnintel


def test_parse_epss_and_apply_merge() -> None:
    payload = {
        "data": [
            {"cve": "CVE-2026-0001", "epss": "0.73", "percentile": "0.98"},
            {"cve": " cve-2026-0002 ", "epss": "0.01", "percentile": "0.2"},
            {"cve": "", "epss": "0.5"},
            "junk",
        ]
    }
    rows = vulnintel.parse_epss(payload)
    assert len(rows) == 2
    assert rows[0] == {"cve_id": "CVE-2026-0001", "epss": 0.73, "epss_percentile": 0.98}
    assert rows[1]["cve_id"] == "CVE-2026-0002" and rows[1]["epss"] == 0.01
    assert vulnintel.parse_epss({}) == []

    nvd = {"vulnerabilities": [{"cve": {"id": "CVE-2026-0001", "descriptions": [], "metrics": {}}}]}
    kev = {"vulnerabilities": [{"cveID": "CVE-2026-0001", "vendorProject": "v", "product": "prod", "vulnerabilityName": "x"}]}
    entries = vulnintel.parse_nvd(nvd) + vulnintel.parse_kev(kev)
    assert vulnintel.apply_epss(entries, rows) == 2
    merged = vulnintel.dedup_entries(entries)
    assert len(merged) == 1
    assert merged[0]["kev"] is True
    assert merged[0]["epss"] == 0.73 and merged[0]["epss_percentile"] == 0.98


def test_fastlane_intel_rows_and_ranking_with_epss() -> None:
    cfg = config.FusionConfig(intel_fastlane_cvss=9.0)
    entries = [
        {"cve_id": "CVE-A", "cvss": 9.8, "kev": False, "products": ["prod"], "summary": "high", "published": ""},
        {"cve_id": "CVE-B", "cvss": 4.2, "kev": False, "products": [], "summary": "low", "published": ""},
        {"cve_id": "CVE-C", "cvss": 0.0, "kev": True, "products": [], "summary": "kev", "published": ""},
        {"cve_id": "CVE-D", "cvss": 3.0, "kev": False, "epss": 0.62, "products": [], "summary": "epss", "published": ""},
        {"cve_id": "CVE-E", "cvss": 5.0, "kev": False, "epss": 0.1, "products": [], "summary": "meh", "published": ""},
    ]
    fast = vulnintel.fastlane(entries, cfg)
    assert {e["cve_id"] for e in fast} == {"CVE-A", "CVE-C", "CVE-D"}

    rows = vulnintel.build_intel_rows(entries)
    by_id = {r["payload"]["cve_id"]: r for r in rows}
    assert by_id["CVE-D"]["payload"]["epss"] == 0.62
    assert by_id["CVE-A"]["payload"]["epss"] == 0.0

    ranked = [
        {"cve_id": "CVE-LOW-CVSS-HIGH-EPSS", "cvss": 7.5, "kev": False, "epss": 0.8, "products": ["nginx"], "summary": "e"},
        {"cve_id": "CVE-HIGH-CVSS-LOW-EPSS", "cvss": 9.8, "kev": False, "epss": 0.1, "products": ["nginx"], "summary": "c"},
        {"cve_id": "CVE-KEV", "cvss": 5.0, "kev": True, "epss": 0.0, "products": ["nginx"], "summary": "k"},
    ]
    hints = vulnintel.match_fingerprint(ranked, ["nginx"])
    assert [h["cve_id"] for h in hints] == [
        "CVE-KEV", "CVE-LOW-CVSS-HIGH-EPSS", "CVE-HIGH-CVSS-LOW-EPSS",
    ]
    assert hints[1]["epss"] == 0.8


def test_sync_fetches_epss_and_merges() -> None:
    called: list[str] = []

    def fake(url, params, headers):
        called.append(url)
        if "cves/2.0" in url:
            return {
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2026-3001",
                            "descriptions": [{"lang": "en", "value": "high epss bug"}],
                            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.0}}]},
                            "configurations": [{"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:v:demo:*:*:*:*:*:*:*:*"}]}]}],
                        }
                    },
                    {
                        "cve": {
                            "id": "CVE-2026-3002",
                            "descriptions": [{"lang": "en", "value": "low epss bug"}],
                            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 4.0}}]},
                        }
                    },
                ]
            }
        if "epss" in url:
            return {"data": [{"cve": "CVE-2026-3001", "epss": "0.91", "percentile": "0.99"}]}
        return {"vulnerabilities": []}

    res = vulnintel.sync(
        fetcher=fake,
        cfg=config.FusionConfig(intel_sync_enabled=True, intel_fastlane_cvss=9.0),
        include_kev=False,
        include_ghsa=False,
    )
    assert res["ok"] is True and res["errors"] == []
    assert any("epss" in u for u in called)
    assert res["epss_matched"] == 1
    by_id = {e["cve_id"]: e for e in res["entries"]}
    assert by_id["CVE-2026-3001"]["epss"] == 0.91 and by_id["CVE-2026-3001"]["epss_percentile"] == 0.99
    assert by_id["CVE-2026-3002"]["epss"] == 0.0
    assert res["fastlane_count"] >= 1
    assert [e["cve_id"] for e in res["fastlane"]] == ["CVE-2026-3001"]
    rows = {r["payload"]["cve_id"]: r for r in res["rows"]}
    assert rows["CVE-2026-3001"]["payload"]["epss"] == 0.91
