from datetime import datetime, timedelta, timezone
from detection.rules import detect_brute_force

recent_events = []
start_time = datetime.now(timezone.utc)

for cycle in range(1, 4):

    print(f"\n--- Monitoring Cycle {cycle} ---")

    for attempt in range(2):

        event_time = start_time + timedelta(
            seconds=(cycle - 1) * 30 + attempt
        )

        event = {
            "event_id": "4625",
            "record_id": cycle * 10 + attempt,
            "time": event_time.isoformat(),
            "event_data": {
                "TargetUserName": "testuser",
                "IpAddress": "192.168.1.100"
            }
        }

        recent_events.append(event)

    alerts = detect_brute_force(recent_events)

    print("Accumulated events:", len(recent_events))

    if alerts:
        print("[SUCCESS] Brute-force attack detected!")
        print("Severity:", alerts[0]["severity"])
        print("Failed attempts:", alerts[0]["failed_attempts"])
        print("Source IP:", alerts[0]["source_ip"])
    else:
        print("[INFO] No alert triggered yet.")

if alerts and alerts[0]["failed_attempts"] >= 5:
    print("\n[PASS] Rolling detection test successful!")
else:
    print("\n[FAIL] Rolling detection test unsuccessful!")