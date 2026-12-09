import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend import config, database
from backend.main import app, manager
from backend.services.analysis_service import AnalysisManager


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_path = tmp_path / "test.db"
    data_dir = tmp_path / "analyses"
    database.init_db(db_path)
    test_mgr = AnalysisManager(db_path=db_path, data_dir=data_dir)
    monkeypatch.setattr("backend.main.manager", test_mgr)
    with TestClient(app) as c:
        yield c


def test_health(client: TestClient):
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["engine_available"] is True


def test_reject_invalid_and_oversized_uploads(client: TestClient):
    # Wrong extension
    r = client.post("/api/analyses", files={"file": ("bad.txt", b"hello", "text/plain")}, data={"workers": "2"})
    assert r.status_code == 400

    # PCAPNG magic
    r = client.post("/api/analyses", files={"file": ("cap.pcap", b"\x0a\x0d\x0d\x0a" + b"\x00" * 24, "application/octet-stream")}, data={"workers": "2"})
    assert r.status_code == 400

    # Invalid workers
    synth = Path(config.BASE_DIR / "tests" / "fixtures" / "generated" / "netsentry_synthetic.pcap").read_bytes()
    r = client.post("/api/analyses", files={"file": ("s.pcap", synth, "application/octet-stream")}, data={"workers": "0"})
    assert r.status_code == 400


def test_full_e2e_upload_engine_report_alerts_download_delete(client: TestClient):
    synth = Path(config.BASE_DIR / "tests" / "fixtures" / "generated" / "netsentry_synthetic.pcap").read_bytes()
    r = client.post("/api/analyses", files={"file": ("netsentry_synthetic.pcap", synth, "application/octet-stream")}, data={"workers": "4"})
    assert r.status_code == 202
    aid = r.json()["id"]

    # Poll until COMPLETED
    status = "QUEUED"
    for _ in range(150):
        st = client.get(f"/api/analyses/{aid}")
        assert st.status_code == 200
        status = st.json()["status"]
        if status in ("COMPLETED", "FAILED"):
            break
        time.sleep(0.1)
    assert status == "COMPLETED"

    # Report
    rep = client.get(f"/api/analyses/{aid}/report")
    assert rep.status_code == 200
    rj = rep.json()
    assert rj["schemaVersion"] == "1.0.0"
    assert rj["packetStats"]["totalPackets"] == 201
    assert len(rj["alerts"]) == 7

    # Alerts pagination & filtering
    al = client.get(f"/api/analyses/{aid}/alerts?rule=PORT_SCAN&page=1&page_size=10")
    assert al.status_code == 200
    assert al.json()["total"] == 2

    # Download
    dl = client.get(f"/api/analyses/{aid}/download")
    assert dl.status_code == 200

    # Delete
    de = client.delete(f"/api/analyses/{aid}")
    assert de.status_code == 200
    assert client.get(f"/api/analyses/{aid}").status_code == 404
