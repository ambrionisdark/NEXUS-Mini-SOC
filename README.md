# NEXUS — Windows Mini-SOC Platform

A lightweight Security Operations Center (SOC) monitoring platform built with Python to collect Windows Security Events, identify suspicious login activity, generate security alerts, and support basic security investigations through a Streamlit dashboard.

## Overview

NEXUS is a Windows-based Mini-SOC project designed to demonstrate fundamental SOC monitoring and incident investigation workflows.

It continuously monitors Windows Security Event Logs, processes relevant authentication events, applies detection rules, and stores generated alerts and security events in an SQLite database.

The platform also provides a web-based dashboard for monitoring events, reviewing alerts, and managing investigations.

## Key Features

- **Windows Event Collection:** Collects relevant events from Windows Security Logs.
- **Continuous Monitoring:** Checks for new security events at configurable intervals.
- **Brute-Force Detection:** Identifies repeated failed login attempts.
- **Login Correlation:** Detects failed login attempts followed by a successful login.
- **RDP Login Detection:** Identifies remote interactive login activity for investigation.
- **Alert Management:** Stores alerts and supports investigation status updates.
- **Analyst Notes:** Allows analysts to record investigation notes.
- **Evidence Management:** Supports linking security events to alerts.
- **Live Event Monitor:** Displays collected Windows Security Events.
- **Security Analytics:** Provides visual summaries of security activity.
- **MITRE ATT&CK Mapping:** Associates detection rules with relevant techniques.

## Detection Rules

| Detection Rule | Description | Severity | MITRE ATT&CK |
|---|---|---|---|
| Brute Force Detection | Detects 5 or more failed login attempts within 5 minutes. | HIGH | T1110 |
| Failed Logins Followed by Successful Login | Identifies 3 failed login attempts followed by a successful login within the configured correlation window. | HIGH | T1110 |
| Remote Interactive Login Detection | Identifies Windows remote interactive logins (Logon Type 10). | MEDIUM | T1021.001 |

RDP detection generates an investigation alert; it does not automatically mean that the login is malicious.

## Technology Stack

- Python
- Windows Security Event Logs
- pywin32
- SQLite
- Streamlit
- Pandas
- MITRE ATT&CK Framework

## Project Structure

```text
Mini-SOC/
│
├── main.py
├── requirements.txt
│
├── alerts/
│   └── storage.py
│
├── collector/
│   └── windows_logs.py
│
├── config/
│
├── dashboard/
│   └── app.py
│
├── database/
│   └── mini_soc.db
│
├── detection/
│   └── rules.py
│
├── monitoring/
│   └── monitor.py
│
├── reports/
│
└── tests/
    ├── test_alert_pipeline.py
    ├── test_case_management.py
    ├── test_detection.py
    ├── test_live_detection.py
    ├── test_monitor_pipeline.py
    └── test_storage_integration.py
```

## Installation

### Requirements

- Windows 10 or Windows 11
- Python
- Administrator privileges for Windows Security Log collection
- Required Python packages listed in `requirements.txt`

### 1. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd Mini-SOC
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

### 3. Activate the environment

```bash
.venv\Scripts\activate
```

### 4. Install dependencies

```bash
python -m pip install -r requirements.txt
```

## Running NEXUS

### Start the monitoring engine

Open Command Prompt as Administrator.

Navigate to the project directory and activate the virtual environment.

Run:

```bash
python main.py
```

NEXUS will start continuous Windows Security Event monitoring.

### Launch the dashboard

Open another Command Prompt window.

Navigate to the project directory, activate the virtual environment, and run:

```bash
python -m streamlit run dashboard/app.py
```

The dashboard will open in your browser.

Keep the monitoring engine running to see live collection status.

## Testing

NEXUS includes automated tests for its detection engine, database integration, monitoring pipeline, and case management.

Run the tests individually:

```bash
python -m tests.test_detection
python -m tests.test_storage_integration
python -m tests.test_monitor_pipeline
python -m tests.test_case_management
```

### Verified Test Results

| Test | Result |
|---|---|
| Detection Rules | PASS — 3/3 |
| Storage Integration | PASS |
| End-to-End Monitoring Pipeline | PASS |
| Case Management | PASS |

The end-to-end pipeline test successfully verified the generation and storage of three simulated security alerts and eleven simulated security events.

## Limitations

- NEXUS currently focuses on Windows Security Event monitoring.
- Detection depends on Windows auditing configuration and available event data.
- RDP login detection identifies activity requiring investigation, not confirmed attacks.
- The current detection rules cover selected authentication-related behaviours.
- NEXUS is not a vulnerability scanner or a replacement for an enterprise SIEM.

## Future Improvements

- Additional detection rules for suspicious PowerShell activity.
- Privilege escalation detection.
- Malware-related event monitoring.
- Improved threat intelligence integration.
- Additional correlation rules.
- Automated alert notifications.
- Expanded reporting and investigation capabilities.

## Project Purpose

NEXUS was developed as a hands-on cybersecurity project to understand and demonstrate:

- Windows security event monitoring.
- SIEM fundamentals.
- Security alert generation.
- Detection engineering.
- MITRE ATT&CK mapping.
- Incident investigation workflows.
- Python-based security automation.

**NEXUS — Monitor. Detect. Investigate.**

## 📸 Dashboard Screenshots

### 1. Dashboard Overview
![NEXUS Dashboard](screenshots/dashboard.png)

### 2. Alert Investigation & Case Management
![Alert Investigation](screenshots/alert%20investigation%20%26%20case%20management.png)

### 3. Incident Details
![Incident Details](screenshots/incident%20details%20%26%20investigation.png)

### 4. Live Windows Event Monitor
![Live Event Monitor](screenshots/live%20windows%20update%20monitor.png)
