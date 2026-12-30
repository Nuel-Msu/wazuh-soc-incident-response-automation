# Lab Installation and Configuration

## Environment

- Host: Windows 11
- Hypervisor: Oracle VirtualBox
- Guest: Amazon Linux 2023
- Security platform: Wazuh 5.0.0
- VM resources: 4 vCPUs, 8 GB RAM, 50 GB storage

## Implementation

1. Installed VirtualBox and imported the Wazuh OVA.
2. Configured virtual machine networking.
3. Established remote administration using SSH.
4. Verified Wazuh Manager, Indexer and Dashboard services.
5. Enrolled the Windows endpoint using an enrollment token.
6. Configured Windows security event collection.
7. Enabled real-time File Integrity Monitoring.
8. Installed Sysmon and configured event collection.
9. Created and deployed a custom Sigma detection rule.
10. Built Python incident response automation.

## Service Health Verification

```bash
sudo systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard
sudo ss -lntp | grep 1517
```

## Windows Endpoint Verification

```powershell
Get-Service WazuhSvc, Sysmon
```

## Security Controls

- Role-based access control
- Dedicated read-only service account
- SSH tunneling
- TLS certificate verification
- Interactive password entry
- Sensitive data exclusion from Git

## Official Documentation

- https://documentation.wazuh.com/
- https://www.virtualbox.org/
- https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon