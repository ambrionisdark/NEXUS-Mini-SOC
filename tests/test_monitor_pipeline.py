import tempfile
import sqlite3
import gc
from pathlib import Path
from datetime import datetime, timedelta, timezone

import alerts.storage as storage
import monitoring.monitor as monitor_module


def create_event(event_id, record_id, seconds, username, ip, extra=None):

    event_time = datetime.now(timezone.utc) + timedelta(seconds=seconds)

    event_data = {
        "TargetUserName": username,
        "IpAddress": ip
    }

    if extra:
        event_data.update(extra)

    return {
        "event_id": event_id,
        "record_id": record_id,
        "time": event_time.isoformat(),
        "computer": "NEXUS-TEST",
        "event_data": event_data
    }


def create_test_events():

    events = []

    # Brute-force simulation
    for i in range(6):
        events.append(
            create_event(
                4625,
                1001 + i,
                i * 10,
                "brute_user",
                "192.168.1.100"
            )
        )

    # Failed logins followed by successful login
    for i in range(3):
        events.append(
            create_event(
                4625,
                1010 + i,
                100 + i * 10,
                "correlation_user",
                "192.168.1.101"
            )
        )

    events.append(
        create_event(
            4624,
            1013,
            150,
            "correlation_user",
            "192.168.1.101"
        )
    )

    # RDP simulation
    events.append(
        create_event(
            4624,
            1014,
            200,
            "rdp_user",
            "192.168.1.102",
            {"LogonType": "10"}
        )
    )

    return events


class FakeWindowsLogCollector:

    def __init__(self):
        self.called = False

    def collect_events(self):

        if not self.called:

            self.called = True

            print("[TEST] Supplying simulated Windows events.")

            return create_test_events()

        # Stop after the first monitoring cycle.
        raise KeyboardInterrupt


def main():

    original_database_path = storage.DATABASE_PATH
    original_collector = monitor_module.WindowsLogCollector

    temp_directory = tempfile.TemporaryDirectory()
    test_database_path = Path(temp_directory.name) / "monitor_test.db"

    try:

        storage.DATABASE_PATH = test_database_path

        monitor_module.WindowsLogCollector = FakeWindowsLogCollector

        print("\n[INFO] Starting isolated NEXUS pipeline test.")

        monitor = monitor_module.SOCMonitor(interval=0)

        monitor.start()

        saved_alerts = storage.get_alerts()
        saved_events = storage.get_recent_security_events(
            window_minutes=15
        )

        print("\n--- PIPELINE VERIFICATION ---")

        print("Saved security events:", len(saved_events))
        print("Saved alerts:", len(saved_alerts))

        expected_rules = {
            "Brute Force Detection",
            "Failed Logins Followed by Successful Login",
            "Remote Interactive Login Detection"
        }

        actual_rules = {
            alert["rule"] for alert in saved_alerts
        }

        all_checks_passed = True

        if expected_rules.issubset(actual_rules):
            print("[PASS] All three detection alerts were saved.")
        else:
            print("[FAIL] One or more alerts are missing.")
            all_checks_passed = False

        if len(saved_events) == 11:
            print("[PASS] All 11 simulated events were stored.")
        else:
            print("[FAIL] Event count mismatch.")
            all_checks_passed = False

        if len(saved_alerts) == 3:
            print("[PASS] Exactly three alerts were stored.")
        else:
            print("[FAIL] Alert count mismatch.")
            all_checks_passed = False

        if all_checks_passed:
            print("\n[SUCCESS] NEXUS END-TO-END TEST PASSED!")
        else:
            print("\n[FAIL] NEXUS END-TO-END TEST FAILED.")

    finally:

        # Restore original production configuration.
        monitor_module.WindowsLogCollector = original_collector
        storage.DATABASE_PATH = original_database_path

        print("\n[INFO] Original configuration restored.")
        print("[INFO] Production database was not used.")

        # Release references to any unused SQLite connections.
        gc.collect()

        # Checkpoint and close the temporary database explicitly.
        if test_database_path.exists():

            try:
                connection = sqlite3.connect(
                    str(test_database_path),
                    timeout=10
                )

                connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                connection.close()

                print("[INFO] Temporary database connection closed.")

            except sqlite3.Error as error:
                print("[WARNING] Database cleanup:", error)

        # Collect any remaining unused connections.
        gc.collect()

        # Remove the temporary database and its directory.
        temp_directory.cleanup()

        print("[INFO] Temporary database cleaned up.")


if __name__ == "__main__":
    main()