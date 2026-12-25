from fastapi.testclient import TestClient
from app.main import app, API_KEY

client = TestClient(app)
HEADERS = {"X-API-Key": API_KEY}

def test_health():
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"

def test_ingest_and_list():
    payload = {"source_ip":"198.51.100.10","destination_ip":"10.0.0.4",
               "event_type":"brute_force","severity":"high","description":"test event",
               "evidence":{"external_exposure":True,"asset_criticality":"high"}}
    r = client.post("/api/events", json=payload, headers=HEADERS)
    assert r.status_code == 200
    assert r.json()["risk_score"] == 100
    assert client.get("/api/events").status_code == 200

def test_propose_action_requires_auth():
    r = client.post("/api/events/1/propose-action")
    assert r.status_code == 401
