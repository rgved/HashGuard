import os
import smtplib
from email.message import EmailMessage


ENV_FILE = ".env"


def load_env_file(env_path=ENV_FILE):
    values = {}
    if not os.path.exists(env_path):
        return values

    with open(env_path, "r", encoding="utf-8") as env_file:
        for raw_line in env_file:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue

            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()

    return values


def get_config_value(key, env_values):
    return os.getenv(key) or env_values.get(key, "")


def send_alert_email(subject, body):
    env_values = load_env_file()

    recipient = get_config_value("ALERT_EMAIL_TO", env_values)
    sender = get_config_value("ALERT_EMAIL_FROM", env_values)
    password = get_config_value("ALERT_EMAIL_PASSWORD", env_values)
    smtp_host = get_config_value("SMTP_HOST", env_values)
    smtp_port = get_config_value("SMTP_PORT", env_values) or "587"

    if not all([recipient, sender, password, smtp_host]):
        return False

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = sender
    message["To"] = recipient
    message.set_content(body)

    try:
        with smtplib.SMTP(smtp_host, int(smtp_port)) as server:
            server.starttls()
            server.login(sender, password)
            server.send_message(message)
        return True
    except Exception:
        return False
