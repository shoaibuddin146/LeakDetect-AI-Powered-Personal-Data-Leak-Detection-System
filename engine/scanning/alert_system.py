"""
Alert System
Sends notifications when a new detection is created. Runs in MOCK mode
(prints/logs the alert) unless SMTP settings are configured in .env.
"""
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart


def _build_alert_message(user, detection):
    subject = f"[Data Leak Alert] {detection.risk_level} risk: {detection.data_type} exposure detected"
    body = f"""
Hello {user.full_name or user.email},

We detected a potential exposure of your monitored data:

  Data type:   {detection.data_type}
  Risk level:  {detection.risk_level}
  Source:      {detection.source_url}
  Detected at: {detection.detected_at}

Recommended actions:
  - Change your password immediately if this involves a password leak
  - Enable two-factor authentication (2FA) on affected accounts
  - Monitor your accounts for suspicious activity
  - Consider using a password manager

Log in to your dashboard for full details.

- AI-Powered Data Leak Detection System
"""
    return subject, body


def send_email_alert(app, user, detection):
    subject, body = _build_alert_message(user, detection)
    mail_server = app.config.get('MAIL_SERVER')

    if not mail_server:
        # MOCK MODE: no SMTP configured, just log it
        print(f"[MOCK EMAIL ALERT] To: {user.email}\nSubject: {subject}\n{body}")
        return 'mock'

    try:
        msg = MIMEMultipart()
        msg['From'] = app.config['MAIL_DEFAULT_SENDER']
        msg['To'] = user.email
        msg['Subject'] = subject
        msg.attach(MIMEText(body, 'plain'))

        with smtplib.SMTP(mail_server, app.config['MAIL_PORT']) as server:
            if app.config.get('MAIL_USE_TLS'):
                server.starttls()
            if app.config.get('MAIL_USERNAME'):
                server.login(app.config['MAIL_USERNAME'], app.config['MAIL_PASSWORD'])
            server.send_message(msg)
        return 'sent'
    except Exception as e:
        print(f"[ALERT ERROR] Failed to send email to {user.email}: {e}")
        return 'failed'


def send_alert(app, user, detection):
    """Dispatch an alert across the user's enabled notification channels."""
    results = {}
    if user.notify_email:
        results['email'] = send_email_alert(app, user, detection)
    if user.notify_sms:
        # SMS integration (e.g. Twilio) would go here; mocked for now
        print(f"[MOCK SMS ALERT] To: {user.phone} - {detection.risk_level} {detection.data_type} detected")
        results['sms'] = 'mock'
    if user.notify_push:
        print(f"[MOCK PUSH ALERT] To user {user.id} - {detection.risk_level} {detection.data_type} detected")
        results['push'] = 'mock'
    return results
