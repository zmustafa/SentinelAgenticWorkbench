"""Email notifications use configured recipients without changing agent sends."""
import asyncio
import smtplib

import pytest

from app.connectors import email, notify, outlook, registry


@pytest.mark.parametrize(
    ("connector_type", "mode"),
    [("email", "smtp"), ("outlook", "graph"), ("outlook", "office365")],
)
def test_notification_delivers_with_persisted_recipient(
    monkeypatch, tmp_path, connector_type, mode
):
    monkeypatch.setattr(registry, "_PATH", tmp_path / "connectors.json")
    saved = registry.upsert_connector({
        "name": "Alerts",
        "type": connector_type,
        "mode": mode,
        "config": {
            "from_address": "sender@example.com",
            "smtp_host": "smtp.example.com",
            "notification_recipient": "soc@example.com",
        },
    })
    assert registry.public_connector(saved)["config"]["notification_recipient"] == "soc@example.com"
    captured = {}

    class FakeSMTP:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def ehlo(self):
            pass

        def starttls(self):
            pass

        def send_message(self, message):
            captured["to"] = str(message["To"])
            captured["subject"] = str(message["Subject"])
            captured["body"] = message.get_body(preferencelist=("html",)).get_content().strip()

    class FakeResponse:
        status_code = 202
        text = ""

    class FakeGraph:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, headers, json):
            message = json["message"]
            captured["to"] = message["toRecipients"][0]["emailAddress"]["address"]
            captured["subject"] = message["subject"]
            captured["body"] = message["body"]["content"]
            return FakeResponse()

    async def fake_token(config):
        return "fake-token", None

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(outlook.httpx, "AsyncClient", FakeGraph)
    monkeypatch.setattr(outlook, "_graph_token", fake_token)

    result = asyncio.run(
        notify.deliver_to_connector(saved["id"], "Scheduled task", "Task result", "info")
    )
    assert result[0] is True
    assert captured == {
        "to": "soc@example.com",
        "subject": "Scheduled task",
        "body": "Task result",
    }


@pytest.mark.parametrize("connector_type", ["email", "outlook"])
@pytest.mark.parametrize("recipient", ["", "  , ; "])
def test_notification_reports_missing_recipient(monkeypatch, connector_type, recipient):
    monkeypatch.setattr(
        notify, "get_connector",
        lambda _: {"type": connector_type, "notification_recipient": recipient},
    )
    ok, detail = asyncio.run(notify.deliver_to_connector("id", "Title", "Body", "info"))
    assert not ok
    assert "notification recipient" in detail.lower()


@pytest.mark.parametrize("connector_type", ["email", "outlook"])
def test_agent_send_still_requires_explicit_recipient(connector_type):
    config = {
        "smtp_host": "smtp.example.com",
        "from_address": "sender@example.com",
        "notification_recipient": "soc@example.com",
    }
    if connector_type == "email":
        result = email._smtp_send_sync(config, {"subject": "Title", "body": "Body"})
    else:
        result = asyncio.run(outlook._send_graph(config, {"subject": "Title", "body": "Body"}))
    assert result["isError"] is True
    assert "recipient" in result["content"][0].lower()
