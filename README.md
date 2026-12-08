# Active Directory Telemetry, Attack Simulation & Hardening Lab

An end-to-end purple-team lab built on **Windows Server 2025** (`DC01.hosslab.local`) and **Kali Linux** (`10.0.0.251`) to validate Kerberos attack telemetry, engineer high-signal detection rules, and measure Active Directory posture improvements across iterative remediation loops.

## Lab Architecture & Environment
* **Domain Controller:** Windows Server 2025 (`DC01.hosslab.local`, `10.0.0.250`) with tiered OUs, LDAPS (`636`) enabled, and IPv4-pinned DNS (`10.0.0.0/24`).
* **Operator / Adversary Host:** Kali Linux VM (`10.0.0.251`) executing Impacket, NetExec, Hashcat, and RPC enumeration across a bridged LAN segment.
* **Telemetry Pipeline:** Granular Kerberos & Directory Service auditing (`auditpol`), Sysmon (`Sysmon64`), and Windows Defender operational logging.

## Posture Benchmark Results (Before vs. After)

| Assessment Tool | Baseline Posture | Post-Hardening Posture | Key Controls Remediated |
| :--- | :--- | :--- | :--- |
| **PingCastle (v4.1.2)** | Global Score: **45 / 100**<br>Stale Objects: **40 / 100** | Global Score: **35 / 100**<br>Stale Objects: **30 / 100** | Disabled Print Spooler, enforced NTLMv2 (`LmCompatibilityLevel=5`), cleared `Schema Admins`, marked privileged accounts non-delegable, enabled AD Recycle Bin, set `ms-DS-MachineAccountQuota=0`, declared AD subnet |
| **Purple Knight (Community)** | Unhardened baseline (`Spooler`, RC4, weak pre-auth) | **98% (`A-`)** — 12 IOEs | Re-enabled Kerberos pre-auth, enforced AES256 (`msDS-SupportedEncryptionTypes=24`), rotated service/legacy credentials, enabled LDAPS |

## Offensive Validation & Blue-Team Detection Loop

### 1. Unauthenticated AS-REP Roasting (`legacy_batch`)
* **Attack Execution:** Enumerated accounts lacking Kerberos pre-authentication (`UF_DONT_REQUIRE_PREAUTH`) via `impacket-GetNPUsers -no-pass` and cracked the captured `$krb5asrep$23$` ticket offline with `hashcat -m 18200`.
* **Telemetry Captured (`Event ID 4768`):** Verified `Pre-Authentication Type: 0` paired with `Ticket Encryption Type: 0x17` (`RC4-HMAC`) originating from `::ffff:10.0.0.251`, contrasted against standard `Pre-Authentication Type: 2` (`AES256`, `0x12`) user logons.
* **Remediation & Re-Test:** Enabled `DoesNotRequirePreAuth = $false`, rotated account credentials, and confirmed `impacket-GetNPUsers` and SMB authentication failed on re-test.

### 2. Kerberoasting & Windows Server 2025 KDC Enforcement (`svc_sql_reporting`)
* **Attack & KDC Behavior:** Tested SPN discovery and TGS ticket extraction (`impacket-GetUserSPNs`). Observed Windows Server 2025's KDC rejecting hardcoded RC4 (`0x17`) requests with `KDC_ERR_ETYPE_NOSUPP` while negotiating `AES256` (`0x12`) on compliant sessions.
* **Telemetry Captured (`Event ID 4769`):** Correlated TGT `Response ticket hash` (`4768`) to TGS `Request ticket hash` (`4769`) alongside client IP (`10.0.0.251`) and encryption downgrade status codes.
* **Remediation:** Enforced AES-only encryption (`msDS-SupportedEncryptionTypes = 24`) and rotated `svc_sql_reporting` to a 25-character high-entropy password.

### 3. RPC Coercion Surface Closure (`Print Spooler`)
* **Validation:** Disabled `Spooler` on `DC01` and verified via `impacket-rpcdump` that the `\spoolss` named pipe was no longer exposed remotely.

## Repository Structure
* `scripts/harden-ad-baseline.ps1` — Idempotent PowerShell remediation script addressing Kerberos, NTLM, delegation, and DC service exposure.
* `scripts/hunt-kerberos-telemetry.ps1` — PowerShell threat-hunting queries for Windows Security Events `4768` and `4769`.
* `detections/kerberos_asrep_roasting.yml` — Sigma rule detecting `4768` TGT requests with `PreAuthType: 0`.
* `detections/kerberos_rc4_downgrade.yml` — Sigma rule detecting `4769` TGS requests using or failing on legacy RC4 (`0x17`).
