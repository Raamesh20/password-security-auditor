import pytest
from fastapi.testclient import TestClient

from pwaudit.api import create_app
from pwaudit.cli import main

BASE = "http://127.0.0.1:8787"


@pytest.fixture
def client(checker):
    return TestClient(create_app(checker), base_url=BASE)


def test_check(client):
    body = client.post("/api/check", json={"password": "password"}).json()
    assert body["band"] == "leaked" and body["breach"]["count"] == 1000
    assert len(body["attack"]) == 7


def test_check_can_stay_offline(client, service):
    body = client.post("/api/check", json={"password": "password", "check_breaches": False})
    assert body.json()["breach"]["status"] == "skipped" and service.requests == []


def test_sample_audit_and_report(client):
    csv = client.get("/api/sample").text
    assert client.post("/api/audit", json={"csv": csv}).json()["summary"]["total"] == 24
    assert "Password audit report" in client.post("/api/audit/report", json={"csv": csv}).text


def test_generate_and_policy(client):
    assert len(client.post("/api/generate", json={"length": 30}).json()["value"]) == 30
    none = {"lower": False, "upper": False, "digits": False, "symbols": False}
    assert client.post("/api/generate", json=none).status_code == 400
    assert client.post("/api/policy", json={"min_length": 15}).json()["total"] == 12


def test_errors_never_repeat_the_password(client):
    secret = "my-real-password" * 100
    response = client.post("/api/check", json={"password": secret})
    assert response.status_code == 422 and "my-real" not in response.text


@pytest.mark.parametrize(
    "headers",
    [
        {"host": "evil.example"},
        {"host": "127.0.0.1.evil.example:8787"},
        {"origin": "https://evil.example"},
        {"origin": "null"},
        {"origin": "http://127.0.0.1:9999"},
    ],
)
def test_other_sites_are_blocked(client, headers):
    assert client.post("/api/check", json={"password": "x"}, headers=headers).status_code == 403


def test_form_posts_are_blocked(client):
    assert client.post("/api/check", data={"password": "x"}).status_code == 403


def test_own_origin_is_allowed_and_nothing_is_cached(client):
    response = client.post("/api/check", json={"password": "x"}, headers={"origin": BASE})
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert "default-src 'self'" in response.headers["content-security-policy"]


def test_cli_audit(tmp_path, capsys):
    file = tmp_path / "vault.csv"
    file.write_text("name,password\nA,hunter2hunter\nB,hunter2hunter\n", encoding="utf-8")
    report = tmp_path / "report.html"
    args = ["audit", str(file), "--offline", "--report", str(report), "--fail-under", "95"]
    assert main(args) == 1
    assert "hunter2hunter" not in capsys.readouterr().out + report.read_text(encoding="utf-8")
    assert main(["audit", str(tmp_path / "missing.csv")]) == 2


def test_cli_check_reads_a_hidden_prompt(monkeypatch, capsys):
    monkeypatch.setattr("getpass.getpass", lambda _: "Summer2026!")
    assert main(["check", "--offline"]) == 0
    assert "Weak" in capsys.readouterr().out
