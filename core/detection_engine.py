"""
HashGuard - Detection Engine

Purpose:
Applies forensic detection rules on raw Windows event data
and classifies them into risk levels for alert generation.
"""

def classify_event(event_id, message=""):
    """
    Returns:
    (event_name, risk_level, status_text)
    """

    # ---------------- Credential & Logon Events ----------------
    if event_id == 4624:
        return ("Successful Login", "MEDIUM", "Normal/Check")

    elif event_id == 4625:
        return ("Failed Login", "LOW", "Brute force?")

    elif event_id == 4672:
        return ("Admin Privileges Assigned", "HIGH", "⚠ Check")

    # ---------------- SAM / Credential Access ----------------
    elif event_id == 4656:
        if "SAM" in message:
            return ("SAM Access Attempt", "CRITICAL", "⚠ Suspicious")
        return ("Handle Request", "MEDIUM", "Check")

    # ---------------- Process Creation ----------------
    elif event_id == 4688:
        return ("Process Created", "INFO", "Monitor")

    # ---------------- USB File Access ----------------
    elif event_id == 4663:
        if any(drive in message for drive in ["E:\\", "F:\\", "G:\\"]):
            return ("File Access on USB Drive", "HIGH", "⚠ Possible Exfiltration")
        return ("File Access", "LOW", "Normal")

    return (None, None, None)