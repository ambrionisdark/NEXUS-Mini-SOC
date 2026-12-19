import gc
import sqlite3
import tempfile
from pathlib import Path
from datetime import datetime, timedelta, timezone

import alerts.storage as storage

from detection.rules import (
    detect_brute_force,
    detect_failed_then_success,
    detect_remote_interactive_login
)


def create_event(event_id, seconds, username, ip, extra=None):

    event_time = datetime.now(timezone.utc) + timedelta(seconds=seconds)

    event_data = {
        "TargetUserName": username,
        "IpAddress": ip
    }

    if extra:
        event_data.update(extra)

    return {
        "event_id": str(event_id),
        "record_id": seconds + 1000,
        "time": event_time.isoformat(),
        "event_data": event_data
    }


def main():

    original_database_path = storage.DATABASE_PATH
    test_database_path = None
    all_passed = True

    try:

        with tempfile.TemporaryDirectory() as temp_folder:

            test_database_path = (
                Path(temp_folder) / "test_mini_soc.db"
            )

            storage.DATABASE_PATH = test_database_path

            print("\n[INFO] Using temporary test database.")

            storage.initialize_database()

            events = []

            # Test 1: Brute-force events
            for i in range(6):
                events.append(
                    create_event(
                        4625, i * 10,
                        "brute_user",
                        "192.168.1.100"
                    )
                )

            # Test 2: Failed logins followed by success
            for i in range(3):
                events.append(
                    create_event(
                        4625, 100 + i * 10,
                        "correlation_user",
                        "192.168.1.101"
                    )
                )

            events.append(
                create_event(
                    4624, 150,
                    "correlation_user",
                    "192.168.1.101"
                )
            )

            # Test 3: RDP login
            events.append(
                create_event(
                    4624, 200,
                    "rdp_user",
                    "192.168.1.102",
                    {"LogonType": "10"}
                )
            )

            alerts = (
                detect_brute_force(events)
                + detect_failed_then_success(events)
                + detect_remote_interactive_login(events)
            )

            print("\n[INFO] Alerts generated:", len(alerts))

            if len(alerts) != 3:
                all_passed = False

            # Save and verify alerts
            for alert in alerts:

                storage.save_alert(alert)

                if storage.alert_exists(alert):
                    print(
                        "[PASS] Alert saved:",
                        alert["rule"]
                    )
                else:
                    print(
                        "[FAIL] Alert verification:",
                        alert["rule"]
                    )
                    all_passed = False

            # Verify duplicate detection
            print("\n--- Duplicate Verification ---")

            for alert in alerts:

                if storage.alert_exists(alert):
                    print(
                        "[PASS] Duplicate identified:",
                        alert["rule"]
                    )
                else:
                    print(
                        "[FAIL] Duplicate not identified:",
                        alert["rule"]
                    )
                    all_passed = False

            # Verify database contents
            saved_alerts = storage.get_alerts()

            print("\n--- Database Verification ---")
            print("Expected alerts:", len(alerts))
            print("Saved alerts:", len(saved_alerts))

            if len(saved_alerts) == len(alerts):
                print("[PASS] Alert count verified.")
            else:
                print("[FAIL] Alert count mismatch.")
                all_passed = False

            # Verify MITRE information
            for alert in saved_alerts:

                if alert.get("mitre_technique"):
                    print(
                        "[PASS] MITRE information:",
                        alert["rule"],
                        alert["mitre_technique"]
                    )
                else:
                    print(
                        "[FAIL] Missing MITRE information:",
                        alert["rule"]
                    )
                    all_passed = False

            # Release SQLite resources before temporary cleanup.
            gc.collect()

            connection = sqlite3.connect(test_database_path)

            connection.execute(
                "PRAGMA wal_checkpoint(TRUNCATE)"
            )

            connection.close()

            gc.collect()

            print("\n[INFO] Temporary database resources released.")

        print("\n[INFO] Temporary database cleaned up.")

    finally:

        storage.DATABASE_PATH = original_database_path

        print("[INFO] Original database path restored.")

    print("\n===================================")
    print("       INTEGRATION TEST RESULT")
    print("===================================")

    if all_passed:
        print("[SUCCESS] All storage integration checks passed!")
    else:
        print("[FAIL] Some integration checks failed.")


if __name__ == "__main__":
    main()