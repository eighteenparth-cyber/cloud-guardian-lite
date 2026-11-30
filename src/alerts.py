"""Alert formatting and output for Cloud Guardian Lite."""

from typing import Optional


def emit_alert(
    severity: str,
    title: str,
    who: str,
    reason: str,
    ip: Optional[str] = None,
    country: Optional[str] = None,
    action: Optional[str] = None,
) -> str:
    """Print a clear, structured security alert to stdout and return it."""
    lines = [
        "=" * 60,
        f"[{severity.upper()}] {title}",
        f"Who     : {who}",
    ]
    if ip is not None:
        lines.append(f"IP      : {ip}")
    if country is not None:
        lines.append(f"Country : {country}")
    lines.append(f"Reason  : {reason}")
    if action is not None:
        lines.append(f"Action  : {action}")
    lines.append("=" * 60)

    message = "\n".join(lines)
    print(message)
    return message
