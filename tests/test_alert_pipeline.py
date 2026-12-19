from datetime import datetime, timezone

from alerts.storage import (
    initialize_database,
    save_alert,
    alert_exists
)

# Clearly identifiable simulated alert
test_alert = {
    "rule": "Brute Force Detection - PIPELINE TEST",
    "severity": "HIGH",
    "username": "pipeline_test_user",
    "source_ip": "192.0.2.10",
    "failed_attempts": 6,
    "time_window": "5 minutes",
    "first_attempt": "2026-12-14T10:00:00+00:00",
    "last_attempt": "2026-12-14T10:04:00+00:00",
    "description": "SIMULATED TEST ALERT - Not a real attack."
}

print("\n=== MINI-SOC ALERT PIPELINE TEST ===")

# Initialize database
initialize_database()

# Check whether alert already exists
if alert_exists(test_alert):
    print("[INFO] Test alert already exists.")
else:
    save_alert(test_alert)
    print("[SUCCESS] Test alert inserted into SQLite.")

# Verify database storage
if alert_exists(test_alert):
    print("[PASS] Alert successfully verified in SQLite.")
else:
    print("[FAIL] Alert was not found in SQLite.")

print("\n=== PIPELINE TEST COMPLETED ===")