# =========================================================================
# FILE: pcyber_milter.py
# ROLE: Postfix Milter Gateway Proxy Client
#
# FLOW:
#   Thunderbird -> Postfix -> Milter -> Fly.io AI -> Milter -> Accept / Reject
# =========================================================================

import email
import json
import os
import smtplib
import time
from email.mime.text import MIMEText

import Milter
import requests


# =========================================================================
# SYSTEM CORE CONFIGURATION
# =========================================================================

AI_ENGINE_URL = os.getenv(
    "AI_ENGINE_URL",
    "https://your-app.fly.dev/analyze"
)

QUARANTINE_DIR = os.getenv(
    "QUARANTINE_DIR",
    "/var/mail/quarantine"
)

LOG_FILE = os.getenv(
    "PCYBER_LOG_FILE",
    "/var/log/pcyber_siem.log"
)

STRIKE_FILE = os.path.join(
    QUARANTINE_DIR,
    "strike_tracker.json"
)

MILTER_SOCKET = (
    "/var/spool/postfix/"
    "var/run/pcybermilter.sock"
)

# CRITICAL SECURITY FIX: Lowered to 8s to stay strictly inside Postfix milter_data_timeout boundaries
AI_TIMEOUT_SECONDS = 8

MAX_PHISH_STRIKES = 2
MAX_SPAM_STRIKES = 5


# =========================================================================
# LAB DEPLOYMENT TESTING SETTINGS
# =========================================================================

ENABLE_TEST_IP_OVERRIDE = True

TRUSTED_TEST_CLIENT_IPS = {
    "192.0.2.10",
    "198.51.100.20",
    "127.0.0.1",
    "::1"
}

ALLOWED_SIMULATED_IPS = {
    "203.0.113.55"
}


# =========================================================================
# PRODUCTION CATEGORY MATRIX MATCHERS
# =========================================================================

THREAT_CATEGORIES = {
    "Spam-No Phishing",
    "Spam-Phishing",
    "Phishing-No Spam"
}

PHISHING_CATEGORIES = {
    "Spam-Phishing",
    "Phishing-No Spam"
}

SPAM_CATEGORIES = {
    "Spam-No Phishing"
}


# =========================================================================
# PHYSICAL STORAGE ENVIRONMENT SETUP
# =========================================================================

os.makedirs(
    QUARANTINE_DIR,
    exist_ok=True
)

os.makedirs(
    os.path.dirname(MILTER_SOCKET),
    exist_ok=True
)


# =========================================================================
# STATE TRACKER PERSISTENCE HOOKS
# =========================================================================

def load_strikes() -> dict:
    if not os.path.exists(STRIKE_FILE):
        return {}

    try:
        with open(
            STRIKE_FILE,
            "r",
            encoding="utf-8"
        ) as file:
            return json.load(file)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[WARN] Could not load strike database: {exc}")
        return {}


def save_strikes(tracker_data: dict) -> None:
    temporary_file = STRIKE_FILE + ".tmp"
    try:
        with open(
            temporary_file,
            "w",
            encoding="utf-8"
        ) as file:
            json.dump(tracker_data, file, indent=4)
        os.replace(temporary_file, STRIKE_FILE)
    except OSError as exc:
        print(f"[ERROR] Could not save strike database: {exc}")


# =========================================================================
# RECURSIVE MIME STRUCT UNPACKER
# =========================================================================

def extract_plain_text(body_bytes: bytes) -> tuple[str, str]:
    raw_text = body_bytes.decode("utf-8", errors="replace")

    try:
        message = email.message_from_bytes(body_bytes)
        plain_parts = []
        html_parts = []

        if message.is_multipart():
            for part in message.walk():
                content_type = part.get_content_type()
                content_disposition = str(part.get("Content-Disposition", "")).lower()

                if "attachment" in content_disposition:
                    continue

                payload = part.get_payload(decode=True)
                if payload is None:
                    continue

                charset = part.get_content_charset() or "utf-8"
                decoded = payload.decode(charset, errors="replace")

                if content_type == "text/plain":
                    plain_parts.append(decoded)
                elif content_type == "text/html":
                    html_parts.append(decoded)
        else:
            payload = message.get_payload(decode=True)
            if payload is not None:
                charset = message.get_content_charset() or "utf-8"
                decoded = payload.decode(charset, errors="replace")

                if message.get_content_type() == "text/html":
                    html_parts.append(decoded)
                else:
                    plain_parts.append(decoded)

        if plain_parts:
            clean_text = "\n".join(plain_parts).strip()
        elif html_parts:
            clean_text = "\n".join(html_parts).strip()
        else:
            clean_text = raw_text.strip()

        return raw_text, clean_text

    except Exception as exc:
        print(f"[WARN] MIME parsing failed. Using raw body. Error: {exc}")
        return raw_text, raw_text.strip()


# =========================================================================
# MAIL INTERCEPT ENGINE PROXY CORE
# =========================================================================

class PCyberMilter(Milter.Base):

    def __init__(self):
        super().__init__()
        self.id = Milter.uniqueID()
        self.sender_ip = "0.0.0.0"
        self.analysis_sender_ip = "0.0.0.0"
        self.subject = ""
        self.body_bytes = b""
        self.headers = []
        self.recipients = []
        self.is_whitelisted = False
        self.test_sender_ip = None

    def connect(self, hostname, family, hostaddr):
        if hostaddr:
            self.sender_ip = str(hostaddr[0])

        self.analysis_sender_ip = self.sender_ip

        print(f"[MILTER CONNECT] id={self.id}, hostname={hostname}, sender_ip={self.sender_ip}")

        if self.sender_ip in {"127.0.0.1", "::1"}:
            self.is_whitelisted = True
            print("[MILTER BYPASS] Local loopback security notification detected.")
            return Milter.CONTINUE

        tracker = load_strikes()
        ip_data = tracker.get(self.sender_ip, {})
        phish_strikes = ip_data.get("phish_strikes", 0)
        spam_strikes = ip_data.get("spam_strikes", 0)

        if phish_strikes >= MAX_PHISH_STRIKES or spam_strikes >= MAX_SPAM_STRIKES:
            print(f"[EDGE REJECT] Blacklisted sender blocked at connection phase: {self.sender_ip}")
            self.setreply(
                "554", "5.7.1",
                "SMTP connection rejected because the sender exceeded the PCyber security strike threshold."
            )
            return Milter.REJECT

        return Milter.CONTINUE

    def envrcpt(self, recipient, esmtp=None):
        self.recipients.append(recipient)
        return Milter.CONTINUE

    def header(self, name, value):
        self.headers.append((name, value))
        normalized_name = name.lower()

        if normalized_name == "subject":
            self.subject = value

        if normalized_name == "x-pcyber-test-ip":
            self.test_sender_ip = value.strip()
            print(f"[TEST HEADER] Requested simulated IP: {self.test_sender_ip}")

        return Milter.CONTINUE

    def body(self, chunk):
        self.body_bytes += chunk
        return Milter.CONTINUE

    def determine_analysis_sender_ip(self) -> str:
        analysis_ip = self.sender_ip

        if not ENABLE_TEST_IP_OVERRIDE or not self.test_sender_ip:
            return analysis_ip

        if self.sender_ip not in TRUSTED_TEST_CLIENT_IPS:
            print(f"[TEST OVERRIDE DENIED] Source IP {self.sender_ip} is not trusted.")
            return analysis_ip

        if self.test_sender_ip not in ALLOWED_SIMULATED_IPS:
            print(f"[TEST OVERRIDE DENIED] Simulated IP {self.test_sender_ip} is not allowed.")
            return analysis_ip

        print(f"[TEST OVERRIDE ACCEPTED] Real client IP: {self.sender_ip} | Simulated AI IP: {self.test_sender_ip}")
        return self.test_sender_ip

    def eom(self):
        if self.is_whitelisted:
            return Milter.CONTINUE

        raw_email_body, clean_text = extract_plain_text(self.body_bytes)
        self.analysis_sender_ip = self.determine_analysis_sender_ip()

        payload = {
            "subject": self.subject,
            "body": clean_text,
            "sender_ip": self.analysis_sender_ip
        }

        print(f"[AI CALL] id={self.id}, url={AI_ENGINE_URL}, real_sender_ip={self.sender_ip}, analysis_sender_ip={self.analysis_sender_ip}, subject={self.subject!r}")

        try:
            response = requests.post(AI_ENGINE_URL, json=payload, timeout=AI_TIMEOUT_SECONDS)
            print(f"[AI RESPONSE] id={self.id}, status={response.status_code}, body={response.text[:1200]}")
            response.raise_for_status()
            ai_result = response.json()
        except (requests.RequestException, ValueError) as exc:
            print(f"[FAIL-SAFE POLICY] AI Endpoint unreachable or timed out. Graceful open-bypass allowed. Error: {exc}")
            return Milter.CONTINUE

        category = ai_result.get("category", "Safe")
        reason = ai_result.get("reason", "No explanation returned.")
        clean_probability = float(ai_result.get("clean_probability", 0.0))
        spam_probability = float(ai_result.get("spam_probability", 0.0))
        phish_probability = float(ai_result.get("phish_probability", 0.0))
        structural_threat = bool(ai_result.get("structural_threat", False))
        gnn_reason = ai_result.get("gnn_reason", "")

        self.log_to_siem(
            category=category,
            reason=reason,
            clean_probability=clean_probability,
            spam_probability=spam_probability,
            phish_probability=phish_probability,
            structural_threat=structural_threat,
            gnn_reason=gnn_reason
        )

        # =========================================================================
        # SAFE EMAIL HANDLING OVERRIDE (Subject Line Token Modification)
        # =========================================================================
        if category not in THREAT_CATEGORIES:
            print(f"[MILTER ACCEPT] id={self.id}, verified category={category}")
            try:
                new_subject = f"[SAFE] {self.subject}"
                # '1' tells the milter layer to programmatically replace the first instance of Subject found
                self.chgheader("Subject", 1, new_subject)
                print(f"[MILTER SUBJECT MOD] Injected [SAFE] token into subject for transaction {self.id}")
                self.addheader("X-PCyber-Verification", "VERIFIED-BENIGN")
            except Exception as header_exc:
                print(f"[WARN] Failed to rewrite email headers for safe message: {header_exc}")
            return Milter.CONTINUE

        # =========================================================================
        # ACTIVE THREAT REJECTION & CONTAINERIZATION PATH
        # =========================================================================
        self.update_strikes(category)
        self.quarantine_email(raw_body=raw_email_body, category=category, reason=reason)
        self.send_client_notification(
            category=category, reason=reason,
            clean_probability=clean_probability, spam_probability=spam_probability,
            phish_probability=phish_probability, structural_threat=structural_threat,
            gnn_reason=gnn_reason
        )

        self.setreply("554", "5.7.1", f"Message rejected by PCyber AI. Classification: {category}.")
        print(f"[MILTER REJECT] id={self.id}, malicious category confirmed={category}")
        return Milter.REJECT

    def update_strikes(self, category: str) -> None:
        tracker = load_strikes()
        strike_ip = self.sender_ip

        if strike_ip not in tracker:
            tracker[strike_ip] = {
                "phish_strikes": 0,
                "spam_strikes": 0,
                "last_category": None,
                "last_updated": None
            }

        if category in PHISHING_CATEGORIES:
            tracker[strike_ip]["phish_strikes"] += 1
        elif category in SPAM_CATEGORIES:
            tracker[strike_ip]["spam_strikes"] += 1

        tracker[strike_ip]["last_category"] = category
        tracker[strike_ip]["last_updated"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        save_strikes(tracker)
        print(f"[STRIKE INDEX UPDATED] real_sender_ip={strike_ip}, analysis_sender_ip={self.analysis_sender_ip}, category={category}, data={tracker[strike_ip]}")

    def quarantine_email(self, raw_body: str, category: str, reason: str) -> None:
        filename = os.path.join(QUARANTINE_DIR, f"msg_{int(time.time())}_{self.id}.eml")
        try:
            with open(filename, "w", encoding="utf-8") as file:
                file.write("X-PCyber-Status: QUARANTINED\n")
                file.write(f"X-PCyber-Category: {category}\n")
                file.write(f"X-PCyber-Reason: {reason}\n")
                file.write(f"X-PCyber-Real-Sender-IP: {self.sender_ip}\n")
                file.write(f"X-PCyber-Analysis-Sender-IP: {self.analysis_sender_ip}\n")
                file.write(f"Subject: {self.subject}\n")

                for name, value in self.headers:
                    if name.lower() != "subject":
                        file.write(f"{name}: {value}\n")

                file.write("\n")
                file.write(raw_body)
            print(f"[QUARANTINE SUCCESS] Saved securely to {filename}")
        except OSError as exc:
            print(f"[ERROR] Could not quarantine email: {exc}")

    def send_client_notification(self, category: str, reason: str, clean_probability: float, spam_probability: float, phish_probability: float, structural_threat: bool, gnn_reason: str) -> None:
        if not self.recipients:
            return

        alert_text = f"""PCYBER AUTOMATED SECURITY ADVISORY

An inbound email addressed to your mailbox was intercepted and rejected.

SECURITY DECISION MATRIX
------------------------------------------------------------
Classification        : {category}
Real sender IP        : {self.sender_ip}
Analysis sender IP    : {self.analysis_sender_ip}
Original subject      : {self.subject}
Target recipients     : {", ".join(self.recipients)}
Explanation           : {reason}
------------------------------------------------------------

COGNITIVE CLASSIFICATION SIGNALS
Clean probability     : {clean_probability:.4f}
Spam confirmed margin : {spam_probability:.4f}
Phishing probability  : {phish_probability:.4f}
Structural threat     : {structural_threat}
Neighborhood Context  : {gnn_reason}

The original message was prevented from reaching your mailbox and stored in quarantine for administrative review.
"""
        for recipient in self.recipients:
            clean_recipient = recipient.strip("<>")
            message = MIMEText(alert_text, _charset="utf-8")
            message["Subject"] = f"PCyber Security Advisory: [{category}] Threat Blocked"
            message["From"] = "security-gateway@example.com"
            message["To"] = clean_recipient

            try:
                with smtplib.SMTP("127.0.0.1", 25, timeout=10) as smtp_server:
                    smtp_server.send_message(message)
                print(f"[XAI NOTIFICATION SENT] Dispatched advisory loopback to {clean_recipient}")
            except (OSError, smtplib.SMTPException) as exc:
                print(f"[ERROR] Loopback advisory notification delivery failed: {exc}")

    def log_to_siem(self, category: str, reason: str, clean_probability: float, spam_probability: float, phish_probability: float, structural_threat: bool, gnn_reason: str) -> None:
        # Fixed: Probabilities multiplied by 100 and rounded to bypass Kibana dynamic mapping integer truncation anomalies
        log_entry = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "transaction_id": self.id,
            "sender_ip": self.sender_ip,
            "analysis_sender_ip": self.analysis_sender_ip,
            "test_override_used": (self.analysis_sender_ip != self.sender_ip),
            "subject": self.subject,
            "recipients": [recipient.strip("<>") for recipient in self.recipients],
            "ai_classification": category,
            "clean_probability": round(clean_probability * 100, 2),
            "spam_score": round(spam_probability * 100, 2),
            "phish_score": round(phish_probability * 100, 2),
            "structural_threat": structural_threat,
            "gnn_reason": gnn_reason,
            "threat_details": reason
        }

        try:
            with open(LOG_FILE, "a", encoding="utf-8") as file:
                file.write(json.dumps(log_entry, ensure_ascii=False) + "\n")
        except OSError as exc:
            print(f"[ERROR] Writing log segment to Filebeat destination failed: {exc}")


# =========================================================================
# SYSTEM SERVICE RUNTIME INTERFACE
# =========================================================================

def main():
    if os.path.exists(MILTER_SOCKET):
        os.remove(MILTER_SOCKET)

    os.umask(0)
    Milter.factory = PCyberMilter

    print("[RUNNING] PCyber Enforcement Milter started.")
    print(f"[SOCKET] {MILTER_SOCKET}")
    print(f"[AI ENDPOINT] {AI_ENGINE_URL}")
    print(f"[TEST MODE] IP override enabled: {ENABLE_TEST_IP_OVERRIDE}")

    Milter.runmilter("pcybermilter", MILTER_SOCKET, 240)


if __name__ == "__main__":
    main()
