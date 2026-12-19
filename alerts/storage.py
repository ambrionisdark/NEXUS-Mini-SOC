import json
import sqlite3

from pathlib import Path
from datetime import datetime, timedelta, timezone


DATABASE_PATH = (
    Path(__file__).resolve().parents[1]
    / "database"
    / "mini_soc.db"
)


def current_timestamp():
    return datetime.now(timezone.utc).isoformat()


def get_connection():

    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(
        DATABASE_PATH,
        timeout=10
    )

    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA foreign_keys=ON")

    return connection


def initialize_database():

    with get_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule TEXT,
                severity TEXT,
                username TEXT,
                source_ip TEXT,
                failed_attempts INTEGER,
                time_window TEXT,
                first_attempt TEXT,
                last_attempt TEXT,
                description TEXT
            )
        """)

        # Add investigation fields safely to existing databases.
        columns = {
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(alerts)"
            )
        }

        new_columns = [
            ("status", "TEXT DEFAULT 'NEW'"),
            ("created_at", "TEXT"),
            ("updated_at", "TEXT"),
            ("mitre_tactic", "TEXT"),
            ("mitre_technique", "TEXT"),
            ("mitre_name", "TEXT"),
            ("successful_login", "TEXT"),
            ("logon_type", "TEXT"),
        ]

        for name, definition in new_columns:

            if name not in columns:

                connection.execute(
                    f"ALTER TABLE alerts ADD COLUMN "
                    f"{name} {definition}"
                )

        # Give existing alerts a default investigation status.
        connection.execute("""
            UPDATE alerts
            SET status = 'NEW'
            WHERE status IS NULL
        """)

        # Populate timestamps for older alerts.
        connection.execute("""
            UPDATE alerts
            SET created_at = ?
            WHERE created_at IS NULL
        """, (current_timestamp(),))

        connection.execute("""
            UPDATE alerts
            SET updated_at = created_at
            WHERE updated_at IS NULL
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS monitor_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                last_record_id INTEGER NOT NULL,
                last_checked_at TEXT,
                status TEXT DEFAULT 'STARTING',
                last_error TEXT,
                last_batch_count INTEGER DEFAULT 0
            )
        """)

        monitor_columns = {
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(monitor_state)"
            )
        }

        for name, definition in [
            ("last_checked_at", "TEXT"),
            ("status", "TEXT DEFAULT 'STARTING'"),
            ("last_error", "TEXT"),
            ("last_batch_count", "INTEGER DEFAULT 0"),
        ]:

            if name not in monitor_columns:

                connection.execute(
                    f"ALTER TABLE monitor_state "
                    f"ADD COLUMN {name} {definition}"
                )

        connection.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                record_id INTEGER NOT NULL UNIQUE,
                event_id INTEGER NOT NULL,
                event_time TEXT,
                computer TEXT,
                username TEXT,
                source_ip TEXT,
                logon_type TEXT,
                process_name TEXT,
                event_data_json TEXT NOT NULL,
                ingested_at TEXT NOT NULL
            )
        """)

        # Store investigation notes separately.
        connection.execute("""
            CREATE TABLE IF NOT EXISTS alert_notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER NOT NULL,
                note TEXT NOT NULL,
                analyst TEXT DEFAULT 'Analyst',
                created_at TEXT NOT NULL,

                FOREIGN KEY (alert_id)
                REFERENCES alerts(id)
                ON DELETE CASCADE
            )
        """)

        # Link alerts to relevant Windows security events.
        connection.execute("""
            CREATE TABLE IF NOT EXISTS alert_evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER NOT NULL,
                record_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,

                UNIQUE(alert_id, record_id),

                FOREIGN KEY (alert_id)
                REFERENCES alerts(id)
                ON DELETE CASCADE,

                FOREIGN KEY (record_id)
                REFERENCES security_events(record_id)
                ON DELETE CASCADE
            )
        """)

    print("[SUCCESS] Alert and event databases initialized.")


def save_security_events(events):

    if not events:
        return 0

    inserted = 0

    with get_connection() as connection:

        for event in events:

            record_id = event.get("record_id")

            if record_id is None:
                continue

            data = event.get("event_data") or {}

            username = (
                data.get("TargetUserName")
                or data.get("SubjectUserName")
                or data.get("AccountName")
                or "Unknown"
            )

            source_ip = (
                data.get("IpAddress")
                or data.get("SourceNetworkAddress")
                or "—"
            )

            logon_type = data.get("LogonType") or "—"

            process_name = (
                data.get("ProcessName")
                or data.get("CallerProcessName")
                or "—"
            )

            cursor = connection.execute("""
                INSERT OR IGNORE INTO security_events (
                    record_id,
                    event_id,
                    event_time,
                    computer,
                    username,
                    source_ip,
                    logon_type,
                    process_name,
                    event_data_json,
                    ingested_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                int(record_id),
                int(event.get("event_id", 0)),
                event.get("time"),
                event.get("computer"),
                username,
                source_ip,
                logon_type,
                process_name,
                json.dumps(data, ensure_ascii=False),
                current_timestamp()
            ))

            inserted += cursor.rowcount

    return inserted


def update_monitor_state(
    record_id=None,
    status="RUNNING",
    last_error=None,
    batch_count=0
):

    checked = current_timestamp()

    with get_connection() as connection:

        row = connection.execute(
            "SELECT last_record_id FROM monitor_state WHERE id=1"
        ).fetchone()

        current_id = row[0] if row else 0

        new_id = max(
            current_id,
            int(record_id or 0)
        )

        connection.execute("""
            INSERT INTO monitor_state (
                id,
                last_record_id,
                last_checked_at,
                status,
                last_error,
                last_batch_count
            )
            VALUES (1, ?, ?, ?, ?, ?)

            ON CONFLICT(id) DO UPDATE SET
                last_record_id=excluded.last_record_id,
                last_checked_at=excluded.last_checked_at,
                status=excluded.status,
                last_error=excluded.last_error,
                last_batch_count=excluded.last_batch_count
        """, (
            new_id,
            checked,
            status,
            last_error,
            int(batch_count)
        ))


def get_last_record_id():

    with get_connection() as connection:

        row = connection.execute(
            "SELECT last_record_id FROM monitor_state WHERE id=1"
        ).fetchone()

    return row[0] if row else None


def save_last_record_id(record_id):

    update_monitor_state(record_id=record_id)


def alert_exists(alert):

    with get_connection() as connection:

        row = connection.execute("""
            SELECT id
            FROM alerts
            WHERE rule=?
              AND username=?
              AND source_ip=?
              AND first_attempt=?
              AND last_attempt=?
              AND failed_attempts=?
            LIMIT 1
        """, (
            alert["rule"],
            alert["username"],
            alert["source_ip"],
            alert["first_attempt"],
            alert["last_attempt"],
            alert["failed_attempts"]
        )).fetchone()

    return row is not None


def save_alert(alert):

    timestamp = current_timestamp()

    with get_connection() as connection:

        cursor = connection.execute("""
            INSERT INTO alerts (
                rule,
                severity,
                username,
                source_ip,
                failed_attempts,
                time_window,
                first_attempt,
                last_attempt,
                description,
                status,
                created_at,
                updated_at,
                mitre_tactic,
                mitre_technique,
                mitre_name,
                successful_login,
                logon_type
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            alert.get("rule"),
            alert.get("severity"),
            alert.get("username"),
            alert.get("source_ip"),
            alert.get("failed_attempts"),
            alert.get("time_window"),
            alert.get("first_attempt"),
            alert.get("last_attempt"),
            alert.get("description"),
            "NEW",
            timestamp,
            timestamp,
            alert.get("mitre_tactic"),
            alert.get("mitre_technique"),
            alert.get("mitre_name"),
            alert.get("successful_login"),
            alert.get("logon_type")
        ))

        alert_id = cursor.lastrowid

    print("[SUCCESS] Alert saved to database.")

    return alert_id


def get_alerts(status=None, severity=None, limit=100):

    query = "SELECT * FROM alerts WHERE 1=1"
    parameters = []

    if status:

        query += " AND status=?"
        parameters.append(status.upper())

    if severity:

        query += " AND severity=?"
        parameters.append(severity.upper())

    query += " ORDER BY created_at DESC, id DESC LIMIT ?"
    parameters.append(int(limit))

    with get_connection() as connection:

        connection.row_factory = sqlite3.Row

        rows = connection.execute(
            query,
            parameters
        ).fetchall()

    return [dict(row) for row in rows]


def update_alert_status(alert_id, status):

    allowed_statuses = {
        "NEW",
        "INVESTIGATING",
        "RESOLVED",
        "FALSE POSITIVE"
    }

    status = str(status).strip().upper()

    if status not in allowed_statuses:
        raise ValueError(
            f"Invalid alert status: {status}"
        )

    with get_connection() as connection:

        cursor = connection.execute("""
            UPDATE alerts
            SET status=?,
                updated_at=?
            WHERE id=?
        """, (
            status,
            current_timestamp(),
            int(alert_id)
        ))

    return cursor.rowcount > 0


def add_alert_note(alert_id, note, analyst="Analyst"):

    note = str(note).strip()

    if not note:
        raise ValueError("Note cannot be empty.")

    with get_connection() as connection:

        cursor = connection.execute("""
            INSERT INTO alert_notes (
                alert_id,
                note,
                analyst,
                created_at
            )
            SELECT ?, ?, ?, ?
            WHERE EXISTS (
                SELECT 1 FROM alerts WHERE id=?
            )
        """, (
            int(alert_id),
            note,
            analyst,
            current_timestamp(),
            int(alert_id)
        ))

        if cursor.rowcount == 0:
            raise ValueError(
                f"Alert {alert_id} does not exist."
            )

        connection.execute("""
            UPDATE alerts
            SET updated_at=?
            WHERE id=?
        """, (
            current_timestamp(),
            int(alert_id)
        ))

    return cursor.lastrowid


def get_alert_notes(alert_id):

    with get_connection() as connection:

        connection.row_factory = sqlite3.Row

        rows = connection.execute("""
            SELECT id, alert_id, note, analyst, created_at
            FROM alert_notes
            WHERE alert_id=?
            ORDER BY created_at ASC, id ASC
        """, (int(alert_id),)).fetchall()

    return [dict(row) for row in rows]


def link_alert_evidence(alert_id, record_id):

    with get_connection() as connection:

        cursor = connection.execute("""
            INSERT OR IGNORE INTO alert_evidence (
                alert_id,
                record_id,
                created_at
            )
            SELECT ?, ?, ?
            WHERE EXISTS (
                SELECT 1 FROM alerts WHERE id=?
            )
            AND EXISTS (
                SELECT 1 FROM security_events WHERE record_id=?
            )
        """, (
            int(alert_id),
            int(record_id),
            current_timestamp(),
            int(alert_id),
            int(record_id)
        ))

    return cursor.rowcount > 0


def get_alert_evidence(alert_id):

    with get_connection() as connection:

        connection.row_factory = sqlite3.Row

        rows = connection.execute("""
            SELECT
                e.record_id,
                e.event_id,
                e.event_time,
                e.computer,
                e.username,
                e.source_ip,
                e.logon_type,
                e.process_name,
                e.event_data_json,
                ae.created_at AS linked_at
            FROM alert_evidence ae
            JOIN security_events e
                ON ae.record_id = e.record_id
            WHERE ae.alert_id=?
            ORDER BY e.event_time ASC
        """, (int(alert_id),)).fetchall()

    return [dict(row) for row in rows]


def get_recent_security_events(window_minutes=5):

    cutoff = (
        datetime.now(timezone.utc)
        - timedelta(minutes=window_minutes)
    )

    with get_connection() as connection:

        rows = connection.execute("""
            SELECT
                record_id,
                event_id,
                event_time,
                event_data_json
            FROM security_events
            WHERE event_time IS NOT NULL
            ORDER BY event_time DESC
        """).fetchall()

    recent_events = []

    for record_id, event_id, event_time, event_data_json in rows:

        try:

            parsed_time = datetime.fromisoformat(
                event_time.replace("Z", "+00:00")
            )

            if parsed_time.tzinfo is None:

                parsed_time = parsed_time.replace(
                    tzinfo=timezone.utc
                )

            if parsed_time >= cutoff:

                recent_events.append({
                    "record_id": record_id,
                    "event_id": event_id,
                    "time": event_time,
                    "event_data": json.loads(event_data_json)
                })

        except (
            ValueError,
            TypeError,
            json.JSONDecodeError
        ):
            continue

    return recent_events