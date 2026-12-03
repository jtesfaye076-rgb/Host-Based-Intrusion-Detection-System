# HIDS Enterprise — Production Deployment & Operations Guide

## Overview

**HIDS Enterprise** is an enterprise-grade Host-Based Intrusion Detection System and Endpoint Detection and Response (EDR) platform inspired by the architecture and capabilities of Wazuh. It is built to monitor genuine Windows endpoint activity with zero simulated data.

The platform natively supports two core deployment architectures:

1. **Standalone Mode (Single-PC):** The complete platform (collectors, shared detection engine, SQLite database, REST API, WebSockets, and React SOC dashboard) runs on a single computer and monitors that computer locally in-process without requiring external agents or open network gRPC ports.
2. **Centralized Mode (Multi-PC):** A central server orchestrates security monitoring across multiple remote workstations and servers, receiving telemetry and event logs over mutual TLS (mTLS) gRPC streams on ports `50051` (EDR) and `50052` (HIDS).

---

## 1. Architecture Comparison

| Feature | Standalone Mode (Single PC) | Centralized Mode (Multi-PC) |
| :--- | :--- | :--- |
| **Primary Use Case** | Individual analyst laptop, air-gapped forensic workstation, single production server | Corporate network, SOC team monitoring dozens/hundreds of endpoints |
| **Collectors** | In-process asynchronous threads (`LocalCollectorService`) | Remote background daemon (`agent.main`) |
| **Ingestion Pipeline** | In-process Python `asyncio.Queue` (Zero network overhead) | Bidirectional gRPC over Mutual TLS (Ports 50051 & 50052) |
| **Network Attack Surface** | Minimized: gRPC network ports closed; HTTP API on `127.0.0.1` | Hardened: mTLS client certificates, HMAC enrollment tokens, rate limits |
| **Database** | SQLite WAL mode (`sentinel_edr.db`) | SQLite WAL or PostgreSQL / TimescaleDB |
| **Offline Resilience** | Direct in-memory buffer | SQLite WAL Agent Spool (`agent_spool.db`) with automatic retry |
| **Dashboard Access** | `http://127.0.0.1:8000/` | `https://soc.company.local:8000/` or reverse proxy |

---

## 2. Standalone Mode Deployment (Single PC)

### 2.1 Prerequisites
- **OS:** Windows 10, Windows 11, Windows Server 2019/2022
- **Python:** Python 3.10 to 3.14 (64-bit recommended)
- **Node.js:** v18+ (Only needed if building frontend from source; pre-compiled static assets are included)

### 2.2 Permissions & Integrity Levels
- **Administrator / Elevated Prompt (Recommended):**
  - Full access to Windows `Security` audit log channel (Logons 4624/4625, Process executions 4688, User modifications 4720).
  - Raw disk FIM and kernel driver registry audit.
  - Full active response capabilities (firewall IP blocking, workstation locking, process termination).
- **Standard User (Non-Elevated):**
  - The system starts gracefully and honestly reports `PRIVILEGE: STANDARD USER (DEGRADED)` in the header.
  - Windows `System` and `Application` log channels remain active.
  - `Security` channel is reported as `DEGRADED_UNPRIVILEGED (Error 1314)`.
  - Process monitoring, software inventory, CIS SCA benchmark reading, and network socket auditing operate with current user privileges.

### 2.3 Starting Standalone Mode
Run the unified launcher with `standalone` mode:
```powershell
# Open PowerShell (Run as Administrator for full Security channel access)
cd "C:\path\to\hids-enterprise"

# Launch in Standalone Mode
python run_platform.py standalone
```

When started, the terminal displays the pre-flight audit banner:
```
======================================================================
HIDS ENTERPRISE PRE-FLIGHT DIAGNOSTICS & SYSTEM AUDIT
======================================================================
[*] Target Deployment Mode: STANDALONE
[+] [PASS] Operating System: Windows 11 (Build 10.0.26100)
[+] [PASS] Python Environment: Python 3.14.0
[+] [PASS] Privilege Integrity: High / Administrator (Full Security Channel Access)
[+] [PASS] Database Storage: SQLite (WAL Mode Enabled)
[+] [PASS] FIM Baseline Dir: Directory verified (C:\HIDS_Protected)
[+] [PASS] Web SOC Dashboard: Compiled production bundle verified
======================================================================
OVERALL STATUS: OPERATIONAL — All critical prerequisites satisfied.
======================================================================
```

### 2.4 Accessing the SOC Dashboard
Open your web browser and navigate to:
```
http://127.0.0.1:8000/
```
The unified dark-mode dashboard provides immediate visibility into:
- Real-time CPU, RAM, Disk, Process count, and Network sockets.
- Behavioral Z-Score anomalies with plain-English mathematical evidence.
- File Integrity Monitoring (FIM) SHA-256 baselines and unified diff inspection.
- CIS Windows 11 Enterprise Benchmark compliance score and remediation guide.
- Installed software inventory and correlated CVE vulnerability advisories.
- Kernel driver auditing and hidden process stealth cross-check.
- Controlled active response center with dry-run simulation mode and two-person rule approval queue.
- Real Windows Event log stream.

---

## 3. Centralized Mode Deployment (Multi-PC)

### 3.1 Central Management Server Setup

1. **Configure Environment Variables:**
   Create or edit `.env` on the central server:
   ```env
   HIDS_DEPLOYMENT_MODE=server
   API_HOST=0.0.0.0
   API_PORT=8000
   GRPC_HOST=0.0.0.0
   GRPC_EDR_PORT=50051
   GRPC_HIDS_PORT=50052
   GRPC_MTLS_ENABLED=true
   ENROLLMENT_SECRET_KEY=change-this-to-a-secure-random-token-in-production
   ```

2. **Generate PKI Certificates (Mutual TLS):**
   Execute the automated certificate generation script:
   ```powershell
   python scripts/generate_certs.py --ip <SERVER_IP> --dns <SERVER_HOSTNAME>
   ```
   This generates:
   - `certs/ca.crt` & `certs/ca.key`: Root Certificate Authority (4096-bit RSA).
   - `certs/server.crt` & `certs/server.key`: Server certificate signed by CA.
   - `certs/agent.crt` & `certs/agent.key`: Agent client certificate template signed by CA.

3. **Firewall Inbound Rules (Server Machine):**
   Allow incoming connections for API, WebSockets, and gRPC:
   ```powershell
   # Run in Elevated PowerShell on Server
   New-NetFirewallRule -DisplayName "HIDS Dashboard (HTTP 8000)" -Direction Inbound -LocalPort 8000 -Protocol TCP -Action Allow
   New-NetFirewallRule -DisplayName "HIDS Sentinel EDR gRPC (50051)" -Direction Inbound -LocalPort 50051 -Protocol TCP -Action Allow
   New-NetFirewallRule -DisplayName "HIDS Event Ingestion gRPC (50052)" -Direction Inbound -LocalPort 50052 -Protocol TCP -Action Allow
   ```

4. **Launch Central Server:**
   ```powershell
   python run_platform.py server
   ```

### 3.2 Generating Agent Enrollment Tokens
Administrators generate short-lived, cryptographically signed enrollment tokens to provision new agents:
```powershell
# Call the enrollment token endpoint
curl -X POST "http://localhost:8000/api/enrollment/generate-token" `
     -H "Content-Type: application/json" `
     -d '{"endpoint_id": "WS-FINANCE-01", "hostname": "WS-FINANCE-01", "expires_in_hours": 24}'
```
Response:
```json
{
  "enrollment_token": "eyJhbGciOiJIUzI1NiIsIn...",
  "endpoint_id": "WS-FINANCE-01",
  "expires_at": "2026-10-15T12:00:00Z"
}
```

### 3.3 Remote Endpoint Agent Installation

1. **Distribute Agent Package:**
   Copy the `agent/` folder, `certs/ca.crt`, `certs/agent.crt`, and `certs/agent.key` to the target computer (e.g., `C:\Program Files\HIDS-Agent\`).

2. **Configure Remote Agent:**
   Edit `agent/config.py` or supply environment variables:
   ```env
   GRPC_HOST=<CENTRAL_SERVER_IP>
   GRPC_EDR_PORT=50051
   GRPC_HIDS_PORT=50052
   GRPC_MTLS_ENABLED=true
   CA_CERT_PATH=certs/ca.crt
   CLIENT_CERT_PATH=certs/agent.crt
   CLIENT_KEY_PATH=certs/agent.key
   ENROLLMENT_TOKEN=<TOKEN_GENERATED_ABOVE>
   SPOOL_DB_PATH=agent_spool.db
   ```

3. **Run Remote Agent:**
   ```powershell
   # Run as Administrator
   python run_platform.py agent
   ```
   The remote agent enrolls with the central server, establishes bidirectional mTLS streams, and continuously monitors processes, sockets, Windows Event Logs, and software inventory.

4. **Offline Resilience & Spooling:**
   If the network connection between the agent and central server drops, the agent automatically spools all security telemetry and events into local SQLite WAL database `agent_spool.db`. Upon network restoration, the agent drains the spool queue in chronological FIFO order without event loss.

---

## 4. Key Subsystem Operations

### 4.1 Security Configuration Assessment (CIS Benchmark)
- **Engine:** `backend/app/engine/sca.py` evaluates 10 CIS Windows 11 Enterprise hardening rules covering Password Policy, UAC approval mode, Defender Real-Time scanning, Firewall profiles, RDP NLA, and Audit subcategories.
- **On-Demand Scan:** Click **Run Benchmark Scan** in the CIS Benchmark tab, or call:
  ```http
  POST /api/sca/scan
  ```
- **Remediation:** Each failed check provides the exact PowerShell / CMD command required to resolve the finding (e.g., `net accounts /minpwlen:14` or `Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'UserAuthentication' -Value 1`).

### 4.2 Software Inventory & CVE Correlation
- **Registry Auditor:** Harvests 64-bit (`HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall`), 32-bit (`HKLM\Software\WOW6432Node\...`), and User (`HKCU\Software\...`) application registries.
- **CVE Database Correlation:** Automatically correlates discovered versions against known CVE advisories (e.g., CVE-2024-7971, CVE-2023-38831).
- **Execution:** Click **Scan Registry Software** in the Software & CVEs tab, or call:
  ```http
  POST /api/inventory/scan
  POST /api/sca/vulnerabilities/correlate
  ```

### 4.3 Kernel Driver Auditing & Rootkit Detection
- **Driver Audit:** Enumerates all kernel drivers registered under `HKLM\SYSTEM\CurrentControlSet\Services` and cross-references image paths and names against known vulnerable BYOVD (Bring Your Own Vulnerable Driver) exploit signatures.
- **Hidden Process Detection:** Cross-checks high-level kernel API enumerations (`psutil`) against Win32 subsystem queries (`tasklist.exe /FO CSV`) to detect unlinked or hidden stealth processes.

### 4.4 Controlled Active Response & RBAC
- **Supported Containment Actions:**
  - `ISOLATE_ENDPOINT` / `UNISOLATE_ENDPOINT`: Blocks all network traffic while maintaining gRPC management connectivity.
  - `LOCK_ENDPOINT`: Locks the interactive Windows user desktop session.
  - `KILL_PROCESS`: Terminates malicious processes by PID.
  - `BLOCK_IP` / `UNBLOCK_IP`: Injects host firewall rules to sever C2 IP connections.
  - `DISABLE_USER`: Disables compromised local Windows accounts (`net user <name> /active:no`).
- **Two-Person Rule & RBAC:**
  - Critical containment actions (`ISOLATE_ENDPOINT`, `DISABLE_USER`) require the `admin` role. Non-administrative analysts attempting to approve or dispatch these actions receive `403 Forbidden`.
- **Dry-Run Simulation Mode:**
  - Toggle **Dry-Run Simulation ON** in the Response Center to safely test response rules in production environments without impacting business operations. All decisions and command dispatches are logged to the audit trail with a `[DRY-RUN SIMULATION]` label.

### 4.5 Air-Gapped Threat Intel Management
For high-security or isolated offline networks:
- **Export Bundle:** In the Threat Intel tab, click **Export Air-Gap Bundle** or call `POST /api/threat-intel/bundle/export`. The system outputs a versioned JSON bundle containing all rules with a canonical SHA-256 checksum.
- **Import Bundle:** On the air-gapped machine, open the **Import Air-Gap Bundle** modal, paste the bundle JSON, and click **Verify Checksum & Import**. The engine validates the hash against tampering and hot-reloads the signature database in memory.

---

## 5. Automated Verification & Regression Testing

The platform includes automated end-to-end regression test scripts covering every phase:

| Phase | Test Script | Verified Capability |
| :--- | :--- | :--- |
| **Phase 2** | `scripts/test_phase2_modes_and_events.py` | Standalone/Server config, Common Event Model |
| **Phase 3** | `scripts/test_phase3_standalone_collector.py` | In-process local collection, zero network ports |
| **Phase 4** | `scripts/test_phase4_mtls_and_enrollment.py` | Mutual TLS gRPC, PKI CA, Enrollment tokens |
| **Phase 5** | `scripts/test_phase5_collection_and_spool.py` | Expanded Windows Event IDs, registry inventory, offline spool |
| **Phase 6** | `scripts/test_phase6_detection_engine.py` | Shared rules (1102, 4688 LOLBins, 7045), Z-score, incidents |
| **Phase 7** | `scripts/test_phase7_threat_intel_and_bundles.py` | MalwareBazaar, YARA scanner, air-gapped bundles |
| **Phase 8** | `scripts/test_phase8_rootkit_sca_and_cve.py` | Kernel driver auditing, BYOVD, CIS SCA, CVE correlation |
| **Phase 9** | `scripts/test_phase9_active_response_and_rbac.py` | Active response, two-person rule, RBAC, dry-run mode, audit |
| **Phase 10** | `scripts/test_phase10_frontend_and_production.py` | React SOC dashboard SPA, static assets, preflight readiness |

To execute the entire regression suite in a single command:
```powershell
python scripts/run_all_phase_tests.py
```
Expected output:
```
======================================================================
MASTER REGRESSION SUMMARY: 9/9 PHASES PASSED
======================================================================
ALL 9 VERIFICATION PHASES PASSED WITH EXIT CODE 0! ZERO REGRESSIONS DETECTED.
```
