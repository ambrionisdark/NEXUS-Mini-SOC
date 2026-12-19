from collections import defaultdict
from datetime import datetime, timedelta, timezone


UNKNOWN_VALUES = {
    "",
    "unknown",
    "none",
    "null",
    "-",
    "::",
    "0.0.0.0",
}


def parse_timestamp(timestamp):
    """Convert an ISO timestamp into a timezone-aware UTC datetime."""

    if not timestamp:
        return None

    try:
        if isinstance(timestamp, datetime):
            event_time = timestamp
        else:
            event_time = datetime.fromisoformat(
                str(timestamp).replace("Z", "+00:00")
            )

        if event_time.tzinfo is None:
            event_time = event_time.replace(tzinfo=timezone.utc)

        return event_time.astimezone(timezone.utc)

    except (ValueError, TypeError, OverflowError):
        return None


def is_valid_identity(value):
    """Reject missing or placeholder usernames and IP addresses."""

    if value is None:
        return False

    return str(value).strip().lower() not in UNKNOWN_VALUES


def get_event_data(event):
    """Safely return structured event data."""

    event_data = event.get("event_data")

    return event_data if isinstance(event_data, dict) else {}


def detect_brute_force(events, threshold=5, window_minutes=5):
    """Detect repeated failed Windows login attempts."""

    if threshold < 1 or window_minutes < 1:
        return []

    failed_attempts = defaultdict(list)

    for event in events:

        if str(event.get("event_id", "")) != "4625":
            continue

        event_data = get_event_data(event)

        username = event_data.get("TargetUserName")
        ip_address = event_data.get("IpAddress")

        if not is_valid_identity(username):
            continue

        if not is_valid_identity(ip_address):
            continue

        username = str(username).strip()
        ip_address = str(ip_address).strip()

        event_time = parse_timestamp(event.get("time"))

        if event_time is None:
            continue

        failed_attempts[(username, ip_address)].append(event_time)

    alerts = []

    for (username, ip_address), timestamps in failed_attempts.items():

        timestamps.sort()
        left = 0

        for right in range(len(timestamps)):

            while (
                timestamps[right] - timestamps[left]
                > timedelta(minutes=window_minutes)
            ):
                left += 1

            attempts_count = right - left + 1

            if attempts_count >= threshold:

                matching_attempts = timestamps[left:right + 1]

                alerts.append({
                    "rule": "Brute Force Detection",
                    "severity": "HIGH",
                    "username": username,
                    "source_ip": ip_address,
                    "failed_attempts": attempts_count,
                    "time_window": f"{window_minutes} minutes",
                    "first_attempt": matching_attempts[0].isoformat(),
                    "last_attempt": matching_attempts[-1].isoformat(),
                    "description": (
                        f"{attempts_count} failed login attempts "
                        f"detected for {username} from {ip_address}"
                    ),
                    "mitre_tactic": "Credential Access",
                    "mitre_technique": "T1110",
                    "mitre_name": "Brute Force"
                })

                break

    return alerts


def detect_failed_then_success(
    events,
    threshold=3,
    failure_window_minutes=5,
    success_window_minutes=10
):
    """Detect repeated failed logins followed by a successful login."""

    if (
        threshold < 1
        or failure_window_minutes < 1
        or success_window_minutes < 1
    ):
        return []

    failed_logins = defaultdict(list)
    successful_logins = defaultdict(list)

    for event in events:

        event_id = str(event.get("event_id", ""))
        event_data = get_event_data(event)

        if event_id not in ("4624", "4625"):
            continue

        username = event_data.get("TargetUserName")
        ip_address = event_data.get("IpAddress")

        if not is_valid_identity(username):
            continue

        if not is_valid_identity(ip_address):
            continue

        username = str(username).strip()
        ip_address = str(ip_address).strip()

        event_time = parse_timestamp(event.get("time"))

        if event_time is None:
            continue

        key = (username, ip_address)

        if event_id == "4625":
            failed_logins[key].append(event_time)

        elif event_id == "4624":
            successful_logins[key].append(event_time)

    alerts = []

    for key, failures in failed_logins.items():

        username, ip_address = key
        successes = successful_logins.get(key, [])

        if not successes:
            continue

        failures.sort()
        successes.sort()

        left = 0

        for right, failure_time in enumerate(failures):

            while (
                failure_time - failures[left]
                > timedelta(minutes=failure_window_minutes)
            ):
                left += 1

            if right - left + 1 < threshold:
                continue

            matching_success = next(
                (
                    success_time
                    for success_time in successes
                    if failure_time < success_time
                    and success_time - failure_time
                    <= timedelta(minutes=success_window_minutes)
                ),
                None
            )

            if matching_success is None:
                continue

            matching_failures = failures[left:right + 1]

            alerts.append({
                "rule": "Failed Logins Followed by Successful Login",
                "severity": "HIGH",
                "username": username,
                "source_ip": ip_address,
                "failed_attempts": len(matching_failures),
                "time_window": f"{failure_window_minutes} minutes",
                "first_attempt": matching_failures[0].isoformat(),
                "last_attempt": failure_time.isoformat(),
                "successful_login": matching_success.isoformat(),
                "description": (
                    f"{len(matching_failures)} failed login attempts "
                    f"followed by a successful login for {username} "
                    f"from {ip_address}"
                ),
                "mitre_tactic": "Credential Access",
                "mitre_technique": "T1110",
                "mitre_name": "Brute Force"
            })

            break

    return alerts


def detect_remote_interactive_login(events):
    """
    Detect successful Remote Interactive (RDP) logins.

    Event ID: 4624
    Logon Type: 10

    This is an investigation alert, not proof of malicious activity.
    """

    alerts = []
    processed_events = set()

    for event in events:

        if str(event.get("event_id", "")) != "4624":
            continue

        event_data = get_event_data(event)

        logon_type = str(
            event_data.get("LogonType", "")
        ).strip()

        if logon_type != "10":
            continue

        username = event_data.get("TargetUserName")
        ip_address = event_data.get("IpAddress")

        if not is_valid_identity(username):
            continue

        if not is_valid_identity(ip_address):
            continue

        username = str(username).strip()
        ip_address = str(ip_address).strip()

        event_time = parse_timestamp(event.get("time"))

        if event_time is None:
            continue

        record_id = event.get("record_id")

        event_key = (
            ("record", record_id)
            if record_id is not None
            else (
                "event",
                username,
                ip_address,
                event_time.isoformat()
            )
        )

        if event_key in processed_events:
            continue

        processed_events.add(event_key)

        alerts.append({
            "rule": "Remote Interactive Login Detection",
            "severity": "MEDIUM",
            "username": username,
            "source_ip": ip_address,
            "failed_attempts": 1,
            "time_window": "Single successful login",
            "first_attempt": event_time.isoformat(),
            "last_attempt": event_time.isoformat(),
            "description": (
                f"Remote Interactive (RDP) login detected for "
                f"{username} from {ip_address}. "
                f"Analyst investigation recommended."
            ),
            "logon_type": "10",
            "mitre_tactic": "Lateral Movement",
            "mitre_technique": "T1021.001",
            "mitre_name": "Remote Services: Remote Desktop Protocol"
        })

    return alerts