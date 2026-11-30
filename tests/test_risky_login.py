"""Unit tests for the risky login alert-only handler."""

import json
from pathlib import Path

from src.risky_login import handle_login_event

EVENTS_DIR = Path(__file__).resolve().parent.parent / "events"


def _load_event(filename: str) -> dict:
    with (EVENTS_DIR / filename).open("r", encoding="utf-8") as handle:
        return json.load(handle)


def test_root_login_triggers_critical_alert(capsys):
    event = _load_event("login_root.json")
    result = handle_login_event(event)

    assert result["status"] == "alerted"
    assert result["severity"] == "CRITICAL"

    output = capsys.readouterr().out
    assert "[CRITICAL]" in output
    assert "192.0.2.10" in output
    assert "US" in output


def test_no_mfa_login_triggers_high_alert(capsys):
    event = _load_event("login_no_mfa.json")
    result = handle_login_event(event)

    assert result["status"] == "alerted"
    assert result["severity"] == "HIGH"

    output = capsys.readouterr().out
    assert "[HIGH]" in output
    assert "alice" in output
    assert "198.51.100.25" in output
    assert "CA" in output


def test_unusual_country_login_triggers_medium_alert(capsys):
    event = _load_event("login_unusual_country.json")
    result = handle_login_event(event)

    assert result["status"] == "alerted"
    assert result["severity"] == "MEDIUM"

    output = capsys.readouterr().out
    assert "[MEDIUM]" in output
    assert "bob" in output
    assert "203.0.113.42" in output
    assert "JP" in output


def test_unknown_ip_triggers_medium_alert(capsys):
    event = _load_event("login_normal.json")
    event["sourceIPAddress"] = "203.0.113.250"  # Not in IP_COUNTRY_MAP

    result = handle_login_event(event)

    assert result["status"] == "alerted"
    assert result["severity"] == "MEDIUM"
    assert result["country"] == "UNKNOWN"

    output = capsys.readouterr().out
    assert "[MEDIUM]" in output
    assert "UNKNOWN" in output


def test_normal_login_produces_no_alert(capsys):
    event = _load_event("login_normal.json")
    result = handle_login_event(event)

    assert result["status"] == "ok"
    assert result["alerted"] is False
    assert capsys.readouterr().out == ""


def test_failed_login_is_ignored(capsys):
    event = _load_event("login_root.json")
    event["responseElements"]["ConsoleLogin"] = "Failure"

    result = handle_login_event(event)

    assert result["status"] == "ignored"
    assert capsys.readouterr().out == ""
