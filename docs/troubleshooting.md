# Infrastructure Troubleshooting and Lessons Learned

## Incident 01: Indexer Startup Timeout

### Symptoms
- Wazuh indexer failed to initialize within the service timeout.
- Dashboard reported that the server was not ready.

### Investigation
- Reviewed systemd service status.
- Examined service logs.
- Checked available RAM and disk storage.
- Reviewed JVM heap allocation and startup timeout.

### Outcome
Indexer service availability was restored.

## Incident 02: Missing Security Events

### Symptoms
- Endpoint agents were active.
- Security findings were not appearing.

### Investigation
- Validated Windows security auditing.
- Inspected agent configuration and logs.
- Queried OpenSearch directly.
- Identified an empty GeoIP City database.

### Resolution
Downloaded a replacement database from the official Wazuh
distribution, verified its checksum and restored the database.

### Outcome
Security event processing resumed.

## Incident 03: Disconnected Endpoint Agents

### Symptoms
- Both Linux and Windows agents were disconnected.
- Manager service appeared active.

### Investigation

```bash
sudo ss -lntp | grep 1517
sudo tail -n 50 /var/wazuh-manager/logs/wazuh-manager.log
```

The manager was not listening on the agent communication port.
Logs showed that the indexer had become available after the
manager started.

### Resolution

```bash
sudo systemctl restart wazuh-manager
```

### Outcome
The agent communication listener was restored.

### Suspected Root Cause
Service startup dependency issue. The precise underlying cause
was not conclusively established.

## Incident 04: TLS Revocation Verification

Windows curl reported an unknown certificate revocation status
when connecting to the private lab indexer.

Best-effort revocation checking allowed the diagnostic request
while retaining CA and hostname verification.

The Python client uses explicit CA certificate verification.

## Lessons Learned

- A running service is not necessarily a healthy service.
- Dependent services must be ready before applications use them.
- Verify network connectivity before resetting credentials.
- Preserve logs and evidence during troubleshooting.
- Validate remediation with functional tests.
- Apply the principle of least privilege.