import win32evtlog
from core.detection_engine import classify_event

def read_security_logs():
    server = 'localhost'
    log_type = 'Security'

    hand = win32evtlog.OpenEventLog(server, log_type)
    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

    alerts = []

    while True:
        events = win32evtlog.ReadEventLog(hand, flags, 0)
        if not events:
            break

        for event in events:
            event_id = event.EventID & 0xFFFF
            time = str(event.TimeGenerated)

            message = ""
            if event.StringInserts:
                message = " ".join(event.StringInserts)

            event_name, risk, status = classify_event(event_id, message)

            if event_name:
                alerts.append((time, event_name, risk, status))

        if len(alerts) > 30:  # limit for UI performance
            break

    return alerts