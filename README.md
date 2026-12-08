# Active Directory Telemetry, Attack Simulation & Hardening Lab

An end-to-end purple-team lab built on **Windows Server 2025** (`DC01.example.test`) and a Linux validation host to evaluate Kerberos telemetry, develop detection rules, and measure Active Directory posture improvements. Names and addresses in this repository are documentation-only examples; run validation only in an isolated, authorized lab.

## Lab Architecture & Environment
* **Domain Controller:** Windows Server 2025 (`DC01.example.test`, `192.0.2.10`) with tiered OUs, LDAPS (`636`) enabled, and example DNS subnet `192.0.2.0/24`.
* **Validation Host:** Linux VM (`192.0.2.11`) on an isolated virtual network.
* **Telemetry Pipeline:** Granular Kerberos & Directory Service auditing (`auditpol`), Sysmon (`Sysmon64`), and Windows Defender operational logging.

## Posture Benchmark Results (Before vs. After)

| Assessment | Baseline Findings | Remediation Status | Controls Addressed |
| :--- | :--- | :--- | :--- |
| Directory posture review | Initial review identified configuration-hardening opportunities | Follow-up review used to validate remediation | Reduced unnecessary service exposure, strengthened NTLM and Kerberos policy, reviewed privileged access and delegation, enabled recovery protections, restricted machine-account creation, and enabled LDAPS |
| Kerberos review | Legacy encryption and pre-authentication settings were assessed | Service and legacy credentials were rotated where required | Required Kerberos pre-authentication and AES encryption for designated service accounts |

Assessment outcomes are environment-specific. Detailed scores and finding counts are intentionally omitted.

## Offensive Validation & Blue-Team Detection Loop

### 1. Kerberos Pre-Authentication Coverage (`LAB_ASREP_USER`)
* **Validation:** Reviewed a designated test account's pre-authentication configuration in an isolated lab; no ticket material or credentials are included in this repository.
* **Telemetry (`Event ID 4768`):** Reviewed pre-authentication and encryption fields to distinguish expected authentication from requests that require investigation.
* **Remediation & Re-Test:** Required pre-authentication, rotated the test credential, and confirmed the expected configuration and telemetry after remediation.

### 2. Service-Ticket Encryption Policy (`LAB_SQL_SERVICE`)
* **Validation & KDC Behavior:** Reviewed service-ticket encryption policy and confirmed the lab KDC preferred supported AES encryption for compliant accounts.
* **Telemetry (`Event ID 4769`):** Reviewed encryption type and status fields to identify legacy configuration or compatibility issues.
* **Remediation:** Configured the designated test service account for AES encryption and rotated its credential.

### 3. RPC Coercion Surface Closure (`Print Spooler`)
* **Validation:** Disabled the Print Spooler service on the domain controller and confirmed the service exposure was reduced using authorized administrative checks.

## Repository Structure
* `scripts/harden-ad-baseline.ps1` — PowerShell remediation script addressing Kerberos, NTLM, delegation, and DC service exposure; requires an explicit test-account name.
* `scripts/hunt-kerberos-telemetry.ps1` — PowerShell threat-hunting queries for Windows Security Events `4768` and `4769`.
* `detections/kerberos_asrep_roasting.yml` — Sigma rule detecting `4768` TGT requests with `PreAuthType: 0`.
* `detections/kerberos_rc4_downgrade.yml` — Sigma rule detecting `4769` TGS requests using or failing on legacy RC4 (`0x17`).
