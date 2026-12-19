from datetime import datetime, timedelta, timezone

from detection.rules import (
    detect_brute_force,
    detect_failed_then_success,
    detect_remote_interactive_login
)


def create_event(event_id, seconds, username, ip_address, extra_data=None):
    """Create a simulated Windows security event."""

    event_time = datetime.now(timezone.utc) + timedelta(seconds=seconds)

    event_data = {
        "TargetUserName": username,
        "IpAddress": ip_address
    }

    if extra_data:
        event_data.update(extra_data)

    return {
        "event_id": str(event_id),
        "record_id": seconds + 1000,
        "time": event_time.isoformat(),
        "event_data": event_data
    }


def run_test(name, alerts):
    print(f"\n--- {name} ---")

    if alerts:
        print("[PASS] Detection triggered successfully.")

        for alert in alerts:
            print("Rule:", alert.get("rule"))
            print("Severity:", alert.get("severity"))
            print("Description:", alert.get("description"))
    else:
        print("[FAIL] Detection did not trigger.")

    return bool(alerts)


# --------------------------------------------------
# TEST 1: BRUTE-FORCE DETECTION
# --------------------------------------------------

brute_force_events = []

for i in range(6):
    brute_force_events.append(
        create_event(
            4625,
            i * 30,
            "testuser",
            "192.168.1.100"
        )
    )

brute_force_alerts = detect_brute_force(brute_force_events)

test1 = run_test(
    "BRUTE-FORCE DETECTION",
    brute_force_alerts
)


# --------------------------------------------------
# TEST 2: FAILED LOGIN FOLLOWED BY SUCCESSFUL LOGIN
# --------------------------------------------------

login_sequence_events = []

for i in range(3):
    login_sequence_events.append(
        create_event(
            4625,
            i * 30,
            "testuser",
            "192.168.1.101"
        )
    )

login_sequence_events.append(
    create_event(
        4624,
        180,
        "testuser",
        "192.168.1.101"
    )
)

login_sequence_alerts = detect_failed_then_success(
    login_sequence_events
)

test2 = run_test(
    "FAILED LOGIN FOLLOWED BY SUCCESS",
    login_sequence_alerts
)


# --------------------------------------------------
# TEST 3: REMOTE INTERACTIVE LOGIN (RDP)
# --------------------------------------------------

rdp_events = [
    create_event(
        4624,
        10,
        "rdp_testuser",
        "192.168.1.102",
        {"LogonType": "10"}
    )
]

rdp_alerts = detect_remote_interactive_login(rdp_events)

test3 = run_test(
    "REMOTE INTERACTIVE LOGIN DETECTION",
    rdp_alerts
)


# --------------------------------------------------
# FINAL TEST SUMMARY
# --------------------------------------------------

print("\n===================================")
print("       DETECTION TEST SUMMARY")
print("===================================")

print("Brute-force detection:", "PASS" if test1 else "FAIL")
print("Failed-then-success detection:", "PASS" if test2 else "FAIL")
print("RDP detection:", "PASS" if test3 else "FAIL")

passed = sum([test1, test2, test3])

print(f"\nTotal tests passed: {passed}/3")

if passed == 3:
    print("[SUCCESS] All detection rules are working!")
else:
    print("[WARNING] Some detection rules need attention.")