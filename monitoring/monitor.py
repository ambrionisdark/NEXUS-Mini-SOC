import time
from datetime import datetime, timedelta, timezone

from collector.windows_logs import WindowsLogCollector

from detection.rules import (
    detect_brute_force,
    detect_failed_then_success,
    detect_remote_interactive_login
)

from alerts.storage import (
    initialize_database,
    save_security_events,
    save_alert,
    alert_exists,
    get_last_record_id,
    update_monitor_state,
    get_recent_security_events
)


class SOCMonitor:

    def __init__(self, interval=30):

        self.interval = interval
        self.collector = WindowsLogCollector()
        self.running = False

        self.detection_window_minutes = 15

        initialize_database()

        self.last_record_id = get_last_record_id() or 0

        self.recent_events = get_recent_security_events(
            window_minutes=self.detection_window_minutes
        )

        print("[INFO] Monitoring state restored.")

        print(
            f"[INFO] Restored Record ID: "
            f"{self.last_record_id}"
        )

        print(
            f"[INFO] Restored recent events: "
            f"{len(self.recent_events)}"
        )

        print(
            f"[INFO] Detection retention window: "
            f"{self.detection_window_minutes} minutes"
        )

    def start(self):

        print("\n==============================")
        print("       NEXUS LIVE MONITOR")
        print("==============================")

        print(
            f"[INFO] Monitoring interval: "
            f"{self.interval} seconds"
        )

        print(
            f"[INFO] Last processed Record ID: "
            f"{self.last_record_id}"
        )

        self.running = True

        while self.running:

            try:

                print("\n[INFO] Checking Windows Security Logs...")

                events = self.collector.collect_events()

                new_events = [
                    event for event in events
                    if event.get("record_id") is not None
                    and event["record_id"] > self.last_record_id
                ]

                new_events.sort(
                    key=lambda event: event["record_id"]
                )

                saved_count = save_security_events(new_events)

                next_record_id = self.last_record_id

                if new_events:
                    next_record_id = max(
                        event["record_id"]
                        for event in new_events
                    )

                    self.recent_events.extend(new_events)

                cutoff = (
                    datetime.now(timezone.utc)
                    - timedelta(
                        minutes=self.detection_window_minutes
                    )
                )

                self.recent_events = [
                    event for event in self.recent_events
                    if event.get("time")
                    and self.is_recent(event["time"], cutoff)
                ]

                # Detection Rule 1: Brute-force activity.
                brute_force_alerts = detect_brute_force(
                    self.recent_events
                )

                # Detection Rule 2: Failed logins followed by success.
                correlation_alerts = detect_failed_then_success(
                    self.recent_events
                )

                # Detection Rule 3: Remote interactive login.
                remote_login_alerts = detect_remote_interactive_login(
                    self.recent_events
                )

                alerts = (
                    brute_force_alerts
                    + correlation_alerts
                    + remote_login_alerts
                )

                # Process and store alerts.
                for alert in alerts:

                    print("\n[ALERT] Security activity detected!")

                    print("Rule:", alert["rule"])
                    print("Severity:", alert["severity"])
                    print("Username:", alert["username"])
                    print("Source IP:", alert["source_ip"])

                    print(
                        "Failed attempts:",
                        alert["failed_attempts"]
                    )

                    print(
                        "Description:",
                        alert["description"]
                    )

                    if alert.get("successful_login"):
                        print(
                            "Successful login:",
                            alert["successful_login"]
                        )

                    if alert.get("logon_type"):
                        print(
                            "Logon type:",
                            alert["logon_type"]
                        )

                    if alert.get("mitre_technique"):
                        print(
                            "MITRE technique:",
                            alert["mitre_technique"],
                            "-",
                            alert.get("mitre_name", "")
                        )

                    if alert_exists(alert):

                        print("[INFO] Duplicate alert skipped.")

                    else:

                        save_alert(alert)

                        print("[SUCCESS] Alert saved to database.")

                # Save monitor status and checkpoint.
                update_monitor_state(
                    record_id=next_record_id,
                    status="RUNNING",
                    last_error=None,
                    batch_count=saved_count
                )

                self.last_record_id = next_record_id

                print(
                    f"[INFO] New events stored: {saved_count}"
                )

                print(
                    f"[INFO] Last processed Record ID: "
                    f"{self.last_record_id}"
                )

                print(
                    f"[INFO] Events retained for detection: "
                    f"{len(self.recent_events)}"
                )

                print(
                    f"[INFO] Brute-force alerts detected: "
                    f"{len(brute_force_alerts)}"
                )

                print(
                    f"[INFO] Login correlation alerts detected: "
                    f"{len(correlation_alerts)}"
                )

                print(
                    f"[INFO] Remote login alerts detected: "
                    f"{len(remote_login_alerts)}"
                )

                print(
                    f"[INFO] Next check in "
                    f"{self.interval} seconds."
                )

                time.sleep(self.interval)

            except KeyboardInterrupt:

                self.stop()

            except Exception as error:

                print("[ERROR] Monitoring error:", error)

                try:

                    update_monitor_state(
                        record_id=self.last_record_id,
                        status="ERROR",
                        last_error=str(error),
                        batch_count=0
                    )

                except Exception as state_error:

                    print(
                        "[ERROR] Could not update monitor state:",
                        state_error
                    )

                time.sleep(self.interval)

    @staticmethod
    def is_recent(timestamp, cutoff_time):

        try:

            if isinstance(timestamp, datetime):
                event_time = timestamp
            else:
                event_time = datetime.fromisoformat(
                    timestamp.replace("Z", "+00:00")
                )

            if event_time.tzinfo is None:

                event_time = event_time.replace(
                    tzinfo=timezone.utc
                )

            return event_time >= cutoff_time

        except (ValueError, TypeError, AttributeError):

            return False

    def stop(self):

        self.running = False

        update_monitor_state(
            record_id=self.last_record_id,
            status="STOPPED"
        )

        print("\n[INFO] NEXUS monitoring stopped.")


if __name__ == "__main__":

    monitor = SOCMonitor(interval=30)
    monitor.start()