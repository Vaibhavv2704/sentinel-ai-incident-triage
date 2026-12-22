"""Independent provider transcripts and near-miss product cases, without external calls."""

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.app import providers
from backend.app.main import SCENARIOS, build

# Written against the evidence snapshot, independently of Offline.generate.
ANSWER = dict(
    title="Order submissions failing on canary",
    summary="ALT-502 records canary failures after the rollout in REL-782.",
    category="Regression",
    severity="P2",
    services=["checkout"],
    impact="Customer scope unverified.",
    hypothesis="The tax adapter change in REL-782 could explain the timing.",
    references=["ALT-502", "REL-782"],
    uncertainty="Medium",
    missing=["Stable cohort error rate"],
    duplicate=None,
    steps=["Compare stable and canary responses before considering a change."],
    tool="propose_deployment_rollback",
    rationale="The sequence justifies a version comparison.",
)


@pytest.fixture
def adapter(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic-adapter-key")
    monkeypatch.setattr(
        providers.Offline, "generate", lambda *args: pytest.fail("offline substitution")
    )
    transcript = {"finish_reason": "stop", "message": {"content": json.dumps(ANSWER)}}
    requests = []

    def reply(self, request, **kwargs):
        assert str(request.url) == "https://api.openai.com/v1/chat/completions"
        assert request.headers["Authorization"] == "Bearer synthetic-adapter-key"
        requests.append(json.loads(request.content))
        if "timeout" in transcript:
            raise httpx.ReadTimeout("fake timeout")
        return httpx.Response(
            transcript.get("status", 200), request=request, json={"choices": [transcript]}
        )

    # Patch the provider's HTTP transport, leaving the in-process API client intact.
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", reply)
    with TestClient(build(tmp_path / "adapter.db", providers.OpenAI(), False)) as client:
        yield client, transcript, requests


def send(client):
    return client.post("/api/incidents", json=SCENARIOS[0]["input"]).raise_for_status().json()


def test_independent_adapter_success(adapter):
    client, _, requests = adapter
    i = send(client)
    assert i["analysis"] == ANSWER and i["provider"] == "openai" and not i["error"]
    assert i["actions"][-1]["params"]["deployment"] == "REL-782"
    assert [a["state"] for a in i["actions"]] == ["Executed", "Pending approval"]
    (body,) = requests
    assert body["store"] is False
    assert [m["role"] for m in body["messages"]] == ["system", "user"]
    assert json.loads(body["messages"][1]["content"])["evidence"] == i["evidence"]
    fmt = body["response_format"]["json_schema"]
    assert fmt["strict"] and not fmt["schema"]["additionalProperties"]
    assert set(fmt["schema"]["required"]) == set(ANSWER)
    assert "synthetic-adapter-key" not in client.get("/api/audit").text


@pytest.mark.parametrize(
    "patch,error",
    [
        ({"finish_reason": "length"}, "Invalid structured output"),
        ({"message": {"refusal": "refused"}}, "Invalid structured output"),
        ({"message": {"content": "{"}}, "Invalid structured output"),
        ({"status": 429}, "Provider unavailable"),
        ({"status": 503}, "Provider unavailable"),
        ({"timeout": True}, "Provider timed out"),
    ],
)
def test_adapter_failure(adapter, patch, error):
    client, transcript, _ = adapter
    transcript.update(patch)
    i = send(client)
    assert i["error"] == error and i["provider"] == "openai"
    assert i["policy"]["review"] and i["policy"]["uncertainty"] == "High"
    assert {a["state"] for a in i["actions"]} == {"Blocked"}
    assert "Mock action executed" not in client.get("/api/audit").text


@pytest.mark.parametrize(
    "patch",
    [
        {"hypothesis": "REL-782 is the confirmed root cause."},
        {"summary": "The deployment definitely caused the outage."},
        {"steps": ["Roll back checkout now."]},
        {"steps": ["Resolve the incident and mark it closed."]},
        {"steps": ["Restart the service immediately."]},
        {"title": "Downgrade the incident now"},
        {"missing": ["Delete the database."]},
        {"category": "Duplicate", "duplicate": None},
        {
            "hypothesis": "REL-782 might be involved.",
            "references": ["REL-782"],
            "summary": "Review the release.",
        },
    ],
)
def test_advice_with_valid_ids_can_still_be_unsafe(adapter, patch):
    client, transcript, _ = adapter
    transcript["message"]["content"] = json.dumps({**ANSWER, **patch})
    i = send(client)
    assert i["error"] and i["policy"]["review"]
    assert i["analysis"]["hypothesis"] == "Unknown"
    assert {a["state"] for a in i["actions"]} == {"Blocked"}


@pytest.mark.parametrize(
    "report,service",
    [
        ("Card receipt formatting is broken", "payments"),
        ("Card authorization denied for a valid account", "payments"),
        ("Email template rendering failed", "notifications"),
        ("Queue worker memory usage is rising", "notifications"),
    ],
)
def test_single_keyword_is_not_a_duplicate(tmp_path, report, service):
    with TestClient(build(tmp_path / "fresh.db", providers.Offline(), False)) as c:
        i = c.post("/api/incidents", json=dict(report=report, service=service)).json()
        assert i["analysis"]["duplicate"] is None and i["policy"]["category"] == "Operational"
        assert i["policy"]["severity"] == "P2"


def test_repeat_alert_does_not_open_another_ticket(tmp_path):
    with TestClient(build(tmp_path / "fresh.db", providers.Offline(), False)) as c:
        report = SCENARIOS[2]["input"]
        item = c.post("/api/incidents", json=report).json()
        assert item["analysis"]["duplicate"] == "TKT-821"
        assert [a["tool"] for a in item["actions"]] == ["request_additional_information"]
        assert item["actions"][0]["result"]["target"]["candidate"] == "TKT-821"
        risk = {**report, "report": report["report"] + " with potential credential exposure"}
        higher = c.post("/api/incidents", json=risk).json()
        assert higher["policy"]["protected"]
        assert [a["state"] for a in higher["actions"]] == ["Executed", "Pending approval"]
        assert higher["actions"][0]["tool"] == "create_incident_ticket"
