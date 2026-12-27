"""Focused tests for the sample factory risk application."""

import pytest
from fastapi.testclient import TestClient

from app.database import get_risks, load_data
from app.main import create_app
from app.matching import match_asset, prepare_advisories, vendors_match
from app.scoring import risk_score


def test_risk_score_examples_and_limits():
    assert risk_score(7.5, 4, 0.8) == 48.0
    assert risk_score(9.8, 5, 0.4) == 39.2
    assert risk_score(5.3, 2, 1.0) == 21.2

    with pytest.raises(ValueError):
        risk_score(11, 5, 0.4)
    with pytest.raises(ValueError):
        risk_score(5, 0, 1.0)
    with pytest.raises(ValueError):
        risk_score(5, 3, 0.1)


def test_matching_handles_vendor_suffixes_and_firmware_notes():
    assert vendors_match("Company1 AG", "Company1")
    assert vendors_match("Company2, Inc.", "company2")
    assert not vendors_match("Company1", "Company2")

    asset = {
        "asset_id": "HMI-001",
        "vendor": "Company1 AG",
        "product": "Panel View 200",
        "firmware": "4.1",
    }
    advisories = [
        {
            "advisory_id": "ADV-1",
            "title": "Company1 Panel View 200",
            "vendor": "Company1",
            "product": "Panel View 200",
            "affected_products": "Panel View 200 firmware 4.1 and earlier",
        },
        {
            "advisory_id": "ADV-2",
            "title": "Company1 Panel View 200",
            "vendor": "Company1",
            "product": "Panel View 200",
            "affected_products": "Panel View 200 versions before 4.3",
        },
        {
            "advisory_id": "ADV-3",
            "title": "Company2 Panel View 200",
            "vendor": "Company2",
            "product": "Panel View 200",
            "affected_products": "Panel View 200 firmware 4.1",
        },
    ]

    hits = match_asset(asset, prepare_advisories(advisories))
    assert {hit["advisory_id"] for hit in hits} == {"ADV-1", "ADV-2"}
    notes = {hit["advisory_id"]: hit["firmware_note"] for hit in hits}
    assert "4.1 appears" in notes["ADV-1"]
    assert "not named" in notes["ADV-2"]


def test_sample_pipeline_and_zone_filter(tmp_path):
    db_path = tmp_path / "sample.db"
    stats = load_data(db_path)
    assert stats == {"assets": 10, "advisories": 8, "matches": 9}

    risks = get_risks(db_path, limit=10)
    assert len(risks) == 9
    assert risks[0]["asset_id"] == "HMI-003"
    assert risks[0]["score"] == 48.0
    assert risks[1]["asset_id"] == "SPS-014"
    assert risks[1]["score"] == 39.2
    assert "4.1 appears" in risks[0]["firmware_note"]

    industrial_pc = next(item for item in risks if item["asset_id"] == "IPC-007")
    assert industrial_pc["score"] == 21.2
    assert all(item["status"] == "possible" for item in risks)

    press_shop = get_risks(db_path, zone="Press Shop")
    assert {item["asset_id"] for item in press_shop} == {"SPS-014", "SPS-015", "HMI-003"}


def test_dashboard_api_filter_and_confirmation(tmp_path):
    app = create_app(tmp_path / "api.db")
    with TestClient(app) as client:
        page = client.get("/")
        assert page.status_code == 200
        assert "Factory Risk Check" in page.text

        summary = client.get("/api/summary").json()
        assert summary["asset_count"] == 10
        assert summary["advisory_count"] == 8
        assert summary["possible_count"] == 9
        assert summary["confirmed_count"] == 0

        risks = client.get("/api/risks").json()["items"]
        assert risks[0]["asset_id"] == "HMI-003"
        match_id = risks[0]["match_id"]

        confirmed = client.post(
            f"/api/matches/{match_id}/status",
            json={"status": "confirmed"},
        )
        assert confirmed.status_code == 200
        summary = client.get("/api/summary").json()
        assert summary["possible_count"] == 8
        assert summary["confirmed_count"] == 1
        assert client.get("/api/risks").json()["items"][0]["status"] == "confirmed"

        filtered = client.get("/api/risks", params={"zone": "Press Shop"}).json()
        assert len(filtered["items"]) == 3
        assert all(item["zone"] == "Press Shop" for item in filtered["items"])
        assert client.get(
            "/api/summary", params={"zone": "Press Shop"}
        ).json()["asset_count"] == 3

        assert client.post(
            "/api/matches/99999/status", json={"status": "confirmed"}
        ).status_code == 404
        assert client.post(
            f"/api/matches/{match_id}/status", json={"status": "maybe"}
        ).status_code == 422


def test_pdf_report(tmp_path):
    app = create_app(tmp_path / "pdf.db")
    with TestClient(app) as client:
        report = client.get("/report.pdf")
        assert report.status_code == 200
        assert report.headers["content-type"].startswith("application/pdf")
        assert report.content.startswith(b"%PDF")
        assert len(report.content) > 1500

        zone_report = client.get("/report.pdf", params={"zone": "Press Shop"})
        assert zone_report.status_code == 200
        assert zone_report.content.startswith(b"%PDF")
