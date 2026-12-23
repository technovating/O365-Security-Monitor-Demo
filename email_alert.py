import html
import logging
from datetime import datetime
from email.utils import make_msgid
from pathlib import Path
from zoneinfo import ZoneInfo

from alert_manager import time_label
from config import ALERT_CLIENT_ID, ALERT_CLIENT_SECRET, ALERT_RECIPIENT, ALERT_TENANT_ID, SENDER_EMAIL
from graph_mail import build_inline_image_attachment, send_mail

NOTIFY_SEVERITIES = {"LOW", "MEDIUM", "HIGH"}
CENTRAL_TZ = ZoneInfo("America/Chicago")
LOGO_PATH = Path(__file__).parent / "assets" / "logo-icon.png"


def _format_central(time: datetime) -> str:
    if time.tzinfo is not None:
        return time.astimezone(CENTRAL_TZ).strftime("%Y-%m-%d %I:%M:%S %p %Z")
    # Naive timestamps (e.g. main.py's demo) have no known source timezone,
    # so they're shown as-is rather than mislabeled as Central.
    return time.strftime("%Y-%m-%d %I:%M:%S %p") + " (local, timezone unknown)"


def _extract_domain(user, fallback: str) -> str:
    if user and "@" in user:
        return user.split("@", 1)[1]
    return fallback


def _severity_chip(severity: str) -> str:
    """Renders severity the same way the dashboard's chip macro does
    (dashboard/templates/_macros.html) -- solid colors here rather than the
    dashboard's translucent tint, since email clients don't reliably render
    background-color transparency (Outlook's Word engine flattens it to
    opaque), so a solid pill in the same hue family is the email-safe
    equivalent of the same visual language."""
    if severity == "HIGH":
        bg, fg = "#5a2a2a", "#f0a6a6"
    elif severity == "MEDIUM":
        bg, fg = "#5a3d1f", "#f2a35c"
    elif severity == "LOW":
        bg, fg = "#5a5427", "#e6d97a"
    else:
        bg, fg = "#3a4550", "#b9c6d1"

    return (
        f'<span style="display:inline-block; padding:3px 12px; border-radius:999px; '
        f'background-color:{bg}; color:{fg}; font-family:-apple-system,\'Segoe UI\',Helvetica,Arial,sans-serif; '
        f'font-size:11px; font-weight:bold; letter-spacing:0.06em; text-transform:uppercase;">'
        f'{html.escape(severity)}</span>'
    )


def _build_html_body(domain: str, alert: dict, event, logo_cid: str) -> str:
    """Same dark-navy/slate-blue pane-and-chip look as the dashboard
    (dashboard/static/style.css), same seven fields as before -- table-based
    layout with inline styles throughout, since that's what actually
    renders consistently across webmail and Outlook's desktop engine."""
    mono = "font-family:Consolas,'Courier New',monospace; color:#f2f2f3; font-size:13px;"
    plain = "font-family:-apple-system,'Segoe UI',Helvetica,Arial,sans-serif; color:#f2f2f3; font-size:13px;"
    label_style = (
        "font-family:-apple-system,'Segoe UI',Helvetica,Arial,sans-serif; font-size:10.5px; "
        "letter-spacing:0.1em; text-transform:uppercase; color:#8ba0b3;"
    )

    rows = [
        ("Customer", html.escape(domain), plain),
        ("Alert Type", html.escape(alert["type"]), plain),
        ("Severity", _severity_chip(alert["severity"]), plain),
        ("Reason", html.escape(alert["reason"]), plain),
        ("User", html.escape(str(event.user)), mono),
        ("Location", html.escape(", ".join(p for p in (event.state, event.country) if p) or "—"), mono),
        (time_label(alert["type"]), html.escape(_format_central(event.time)), mono),
    ]

    row_html = "".join(
        f'<tr>'
        f'<td width="110" valign="top" style="padding:10px 14px; {"" if i == 0 else "border-top:1px solid #33465a;"} {label_style}">{label}</td>'
        f'<td valign="top" style="padding:10px 14px; {"" if i == 0 else "border-top:1px solid #33465a;"} {value_style}">{value}</td>'
        f'</tr>'
        for i, (label, value, value_style) in enumerate(rows)
    )

    return f"""\
<html>
  <body style="background-color:#1d2d3d; margin:0; padding:24px; font-family:-apple-system,'Segoe UI',Helvetica,Arial,sans-serif;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:520px; margin:0 auto;">
      <tr>
        <td align="center" style="padding-bottom:20px;">
          <div style="font-size:10.5px; letter-spacing:0.2em; text-transform:uppercase; color:#8ba0b3;">Security Alert</div>
          <div style="font-size:19px; font-weight:600; color:#94bce3; margin-top:3px;">Security Monitor</div>
        </td>
      </tr>
      <tr>
        <td style="background-color:#293847; border:1px solid #3f4d5a; border-radius:12px;">
          <table role="presentation" width="100%" cellpadding="0" cellspacing="0">
            {row_html}
          </table>
        </td>
      </tr>
    </table>
  </body>
</html>
"""


def send_email_alert(company: str, alert: dict, event) -> bool:
    if alert["severity"] not in NOTIFY_SEVERITIES:
        return False

    if not SENDER_EMAIL or not ALERT_RECIPIENT:
        logging.warning("SENDER_EMAIL/ALERT_RECIPIENT not configured; skipping email alert for %s", company)
        return False

    domain = _extract_domain(event.user, fallback=company)
    subject = f"[{domain}] {alert['type']} ({alert['severity']})"

    logo_cid = make_msgid(domain="securitymonitor")[1:-1]
    html_body = _build_html_body(domain, alert, event, logo_cid)

    attachments = None
    if LOGO_PATH.exists():
        attachments = [build_inline_image_attachment(LOGO_PATH, logo_cid)]
    else:
        logging.warning("Logo not found at %s; sending email alert without embedded image", LOGO_PATH)

    sent = send_mail(
        tenant_id=ALERT_TENANT_ID,
        client_id=ALERT_CLIENT_ID,
        client_secret=ALERT_CLIENT_SECRET,
        sender_email=SENDER_EMAIL,
        to_email=ALERT_RECIPIENT,
        subject=subject,
        html_body=html_body,
        attachments=attachments,
    )

    if sent:
        logging.info("Email alert sent for %s (%s)", company, alert["severity"])
    else:
        logging.error("Failed to send email alert for %s", company)

    return sent
