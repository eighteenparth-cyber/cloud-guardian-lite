"""Risky Console Login detection handler (alert only, never blocks).

Evaluates CloudTrail-style ConsoleLogin events where ConsoleLogin == "Success"
and prints an alert for:
  - CRITICAL: Root account console login
  - HIGH: Console login without MFA
  - MEDIUM: Login from a country outside ALLOWED_COUNTRIES (or an unknown IP)
"""

from src.alerts import emit_alert
from src.config import ALLOWED_COUNTRIES, IP_COUNTRY_MAP

SEVERITY_RANK = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1}


def _extract_who(user_identity: dict) -> str:
    """Return a human-readable identifier for the user who logged in."""
    return (
        user_identity.get("userName")
        or user_identity.get("arn")
        or user_identity.get("type")
        or "unknown"
    )


def handle_login_event(event: dict) -> dict:
    """Inspect a CloudTrail-style ConsoleLogin event and alert if risky.

    Never blocks or modifies any account; returns a summary dictionary.
    """
    if not isinstance(event, dict):
        return {"status": "ignored", "reason": "Invalid event payload."}

    response_elements = event.get("responseElements") or {}
    if response_elements.get("ConsoleLogin") != "Success":
        return {
            "status": "ignored",
            "reason": "Only successful ConsoleLogin events are evaluated.",
        }

    user_identity = event.get("userIdentity") or {}
    additional_data = event.get("additionalEventData") or {}

    who = _extract_who(user_identity)
    ip = event.get("sourceIPAddress") or "UNKNOWN"
    country = IP_COUNTRY_MAP.get(ip, "UNKNOWN")
    user_type = user_identity.get("type", "")
    mfa_used = additional_data.get("MFAUsed", "No")

    findings: list[tuple[str, str]] = []

    if user_type == "Root":
        findings.append(("CRITICAL", "Root account was used to log in to the console."))

    if mfa_used != "Yes":
        findings.append(("HIGH", "Console login succeeded without MFA."))

    if country not in ALLOWED_COUNTRIES:
        findings.append(
            ("MEDIUM", f"Login from non-allowed or unknown country ({country}).")
        )

    if not findings:
        return {
            "status": "ok",
            "who": who,
            "ip": ip,
            "country": country,
            "alerted": False,
        }

    # Pick the highest severity if multiple conditions matched in one login.
    highest_severity = max(findings, key=lambda item: SEVERITY_RANK[item[0]])[0]
    combined_reason = " ".join(reason for _, reason in findings)

    emit_alert(
        severity=highest_severity,
        title="Risky Console Login Detected",
        who=who,
        ip=ip,
        country=country,
        reason=combined_reason,
        action="ALERT ONLY (no automated block applied)",
    )

    return {
        "status": "alerted",
        "severity": highest_severity,
        "who": who,
        "ip": ip,
        "country": country,
        "reasons": [reason for _, reason in findings],
        "alerted": True,
    }
