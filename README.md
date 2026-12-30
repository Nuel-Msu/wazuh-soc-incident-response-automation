# Wazuh SOC Home Lab & Incident Response Automation

## Project Overview

An end-to-end cybersecurity home lab implementing Security
Information and Event Management (SIEM), endpoint monitoring,
vulnerability detection, custom threat detection and automated
incident analysis.

## Architecture

```mermaid
flowchart TD
    A[Windows Endpoint] --> B[Sysmon and Wazuh Agent]
    C[Linux Endpoint] --> D[Wazuh Manager]
    B --> D
    D --> E[OpenSearch Indexer]
    E --> F[Wazuh Dashboard]
    E --> G[Secure Python API Client]
    G --> H[Incident Analyzer]
    H --> I[JSON and CSV Reports]
```

## Technologies

- Oracle VirtualBox
- Wazuh 5.0.0
- Amazon Linux 2023
- Windows 11
- Microsoft Sysmon
- OpenSearch
- Python
- Sigma detection rules
- SSH and TLS
- Git
- Python unittest

## Implemented Features

- Windows and Linux endpoint monitoring
- Windows authentication failure detection
- Vulnerability inventory and CVE analysis
- Real-time file integrity monitoring
- Sysmon process creation monitoring
- Custom Sigma detection rule deployment
- Authentication incident investigation
- Role-based access control
- Secure OpenSearch REST API integration
- Sliding-window authentication event correlation
- Automated JSON and CSV incident reports

## Security Controls

- Dedicated read-only service account
- Encrypted SSH tunnel
- TLS certificate verification
- Passwords entered interactively
- Sensitive reports excluded from Git

## Application Structure

| File | Responsibility |
|---|---|
| wazuh_client.py | OpenSearch API communication |
| incident_analyzer.py | Authentication event correlation |
| report_generator.py | JSON and CSV reporting |
| main.py | Application orchestration |
| tests/ | Automated unit testing |

## Installation

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Configure the read-only indexer account and obtain the trusted
indexer CA certificate from your own Wazuh deployment.
Store it locally as indexer-ca.pem.

Establish the SSH tunnel using your Wazuh VM address:

```powershell
ssh -N -L 127.0.0.1:19200:127.0.0.1:9200 wazuh-user@<VM_IP>
```

Keep the tunnel open while running the application.

## Usage

```powershell
.\.venv\Scripts\python.exe main.py
```

## Unit Testing

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

All seven analyzer unit tests passed.

## Verified Lab Results

- Successfully monitored Windows and Linux endpoints.
- Detected file creation, modification and deletion.
- Collected Sysmon process creation events.
- Successfully triggered a custom Sigma rule.
- Retrieved 338 security findings during an API test.
- Analyzed six failed authentication findings.
- Automatically generated JSON and CSV incident reports.

## Current Limitations

- Authentication searches retrieve at most 100 findings.
- Events without identifiable accounts are skipped.
- Potential incidents require human investigation.
- Event deduplication and pagination are future improvements.
- No automatic containment actions are performed.

## Disclaimer

This project was developed for authorized cybersecurity education
and controlled home lab experimentation.

## Project Demonstrations

### Endpoint Monitoring
![Endpoint Monitoring](screenshots/01-endpoint-monitoring.png)

### Vulnerability Detection
![Vulnerability Detection](screenshots/02-vulnerability-detection.png)

### Authentication Detection
![Authentication Detection](screenshots/03-authentication-detection.png)

### File Integrity Monitoring
![File Integrity Monitoring](screenshots/04-file-integrity-monitoring.png)

### Custom Sigma Detection
![Custom Sigma Detection](screenshots/05-custom-sigma-detection.png)

### Automated Unit Testing
![Unit Tests](screenshots/06-unit-test-results.png)

## Technical Documentation

- [Installation and Configuration](docs/installation.md)
- [Troubleshooting and Lessons Learned](docs/troubleshooting.md)
- [Custom Sigma Detection Rule](detection-rules/soc-lab-test-command.yml)