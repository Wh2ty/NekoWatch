"""API coverage for Rule Simulator and Incident Casebook."""
from fastapi.testclient import TestClient


def test_rule_simulator_is_read_only(client: TestClient) -> None:
    payload = {
        "name": "simulator-test",
        "enabled": True,
        "field": "severity",
        "operator": "eq",
        "value": "critical",
        "window_seconds": 60,
        "threshold": 2,
        "group_by": "src_ip",
        "severity": "high",
        "cooldown_seconds": 30,
    }
    before = client.get("/api/v1/rules").json()["total"]
    response = client.post("/api/v1/rules/simulate", json=payload)
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["scanned"] >= 0
    assert result["matched"] >= 0
    assert result["potential_fires"] >= 0
    assert isinstance(result["sample_events"], list)
    assert client.get("/api/v1/rules").json()["total"] == before


def test_casebook_create_comment_and_close(client: TestClient) -> None:
    created = client.post(
        "/api/v1/incidents",
        json={
            "title": "Подозрительная активность",
            "description": "Проверка цепочки авторизаций",
            "severity": "high",
            "analyst": "analyst-1",
        },
    )
    assert created.status_code == 201, created.text
    incident_id = created.json()["id"]

    comment = client.post(
        f"/api/v1/incidents/{incident_id}/comments",
        json={"body": "Проверены исходные события", "analyst": "analyst-1"},
    )
    assert comment.status_code == 201, comment.text

    updated = client.patch(
        f"/api/v1/incidents/{incident_id}", json={"status": "closed"}
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["status"] == "closed"

    detail = client.get(f"/api/v1/incidents/{incident_id}")
    assert detail.status_code == 200, detail.text
    assert any(item["kind"] == "comment" for item in detail.json()["activity"])
    assert any(item["kind"] == "status" for item in detail.json()["activity"])


def test_casebook_comment_rejects_whitespace_only() -> None:
    from pydantic import ValidationError
    from domain.casebook import IncidentComment

    try:
        IncidentComment(body="   ")
    except ValidationError:
        pass
    else:
        raise AssertionError("whitespace-only comments must be rejected")
