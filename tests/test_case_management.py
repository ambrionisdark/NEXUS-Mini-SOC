import gc
import sqlite3
import tempfile
from pathlib import Path

import alerts.storage as storage


def main():

    original_database_path = storage.DATABASE_PATH
    temp_folder = tempfile.TemporaryDirectory()

    test_database_path = Path(temp_folder.name) / "case_test.db"

    try:

        storage.DATABASE_PATH = test_database_path

        print("\n===================================")
        print(" NEXUS CASE MANAGEMENT TEST")
        print("===================================")

        # STEP 1: Initialize isolated database.
        storage.initialize_database()

        # STEP 2: Create a temporary test alert.
        test_alert = {
            "rule": "Case Management Test",
            "severity": "HIGH",
            "username": "test_user",
            "source_ip": "192.0.2.50",
            "failed_attempts": 5,
            "time_window": "5 minutes",
            "first_attempt": "2026-12-19T10:00:00+00:00",
            "last_attempt": "2026-12-19T10:04:00+00:00",
            "description": "SIMULATED CASE MANAGEMENT TEST",
            "mitre_tactic": "Credential Access",
            "mitre_technique": "T1110",
            "mitre_name": "Brute Force"
        }

        alert_id = storage.save_alert(test_alert)

        print("\n[PASS] Temporary test alert created.")

        # STEP 3: Test alert status update.
        result = storage.update_alert_status(
            alert_id,
            "INVESTIGATING"
        )

        alerts = storage.get_alerts()
        saved_alert = next(
            alert for alert in alerts
            if alert["id"] == alert_id
        )

        if result and saved_alert["status"] == "INVESTIGATING":
            print("[PASS] Alert status update works.")
        else:
            raise AssertionError("Alert status update failed.")

        # STEP 4: Test analyst notes.
        note_id = storage.add_alert_note(
            alert_id,
            "Simulated investigation note. No real incident.",
            "NEXUS Test Analyst"
        )

        notes = storage.get_alert_notes(alert_id)

        if (
            note_id
            and len(notes) == 1
            and notes[0]["analyst"] == "NEXUS Test Analyst"
        ):
            print("[PASS] Analyst note saved and retrieved.")
        else:
            raise AssertionError("Analyst note test failed.")

        # STEP 5: Store a simulated Windows Security event.
        test_event = {
            "event_id": 4625,
            "record_id": 900001,
            "time": "2026-12-19T10:02:00+00:00",
            "computer": "NEXUS-TEST",
            "event_data": {
                "TargetUserName": "test_user",
                "IpAddress": "192.0.2.50"
            }
        }

        saved_count = storage.save_security_events([test_event])

        if saved_count == 1:
            print("[PASS] Simulated security event stored.")
        else:
            raise AssertionError("Security event storage failed.")

        # STEP 6: Test evidence linking.
        linked = storage.link_alert_evidence(
            alert_id,
            900001
        )

        evidence = storage.get_alert_evidence(alert_id)

        if linked and len(evidence) == 1:
            print("[PASS] Security event linked as alert evidence.")
        else:
            raise AssertionError("Evidence linking failed.")

        # STEP 7: Verify final results.
        print("\n===================================")
        print(" CASE MANAGEMENT TEST RESULTS")
        print("===================================")

        print("Alert status:", saved_alert["status"])
        print("Analyst notes:", len(notes))
        print("Linked evidence records:", len(evidence))

        print("\n[SUCCESS] All case management tests passed!")

    except Exception as error:

        print("\n[FAIL] Case management test failed:", error)
        raise

    finally:

        storage.DATABASE_PATH = original_database_path

        # Release SQLite resources before deleting the temporary database.
        gc.collect()

        if test_database_path.exists():

            connection = sqlite3.connect(test_database_path)
            connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            connection.close()

        gc.collect()

        temp_folder.cleanup()

        print("\n[INFO] Original database configuration restored.")
        print("[INFO] Production database was not modified.")
        print("[INFO] Temporary database cleaned up.")


if __name__ == "__main__":
    main()