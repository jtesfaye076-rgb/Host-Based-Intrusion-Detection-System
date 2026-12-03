# HIDS Enterprise — Unified Host-Based Intrusion Detection & EDR Platform

[![Security Monitoring](https://img.shields.io/badge/Security-HIDS%20%2F%20EDR-cyan.svg)](https://github.com)
[![Architecture](https://img.shields.io/badge/Architecture-Wazuh--Inspired-blue.svg)](https://github.com)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20%2F%20Server-violet.svg)](https://github.com)
[![Modes](https://img.shields.io/badge/Deployment-Standalone%20%26%20Centralized-emerald.svg)](https://github.com)
[![Tests](https://img.shields.io/badge/Tests-All%209%20Phases%20Passed-clean.svg)](https://github.com)

**HIDS Enterprise** is a production-grade Host-Based Intrusion Detection System and Endpoint Detection and Response (EDR) platform inspired by the architecture and capabilities of **Wazuh**. Built specifically for Windows environments, it monitors genuine operating system events, file integrity, network sockets, process trees, and kernel drivers with **zero simulated or fake data**.

---

## 🌟 Key Features

### 1. Dual Deployment Modes
- **Standalone Mode (Single-PC):** The complete platform runs on a single computer and monitors that same computer in-process without requiring a secondary machine, remote agent, or open network gRPC ports.
- **Centralized Mode (Multi-PC):** A central management server coordinates security monitoring across multiple remote workstations and servers over mutual TLS (mTLS) gRPC streams on ports `50051` (EDR) and `50052` (HIDS).

### 2. High-Fidelity OS Collection & Honest Privilege Reporting
- **Windows Event Log Ingestion:** Deep monitoring of Event IDs `1102` (Log Cleared), `4624`/`4625` (Logon Success/Failure), `4688` (Process Creation with Command Line), `4697`/`7045` (Service Installation), `4720`/`4726` (User Account Lifecycle), `7036` (Service State Transitions).
- **Graceful Privilege Degradation:** Honestly detects and reports non-elevated user privilege (`WinError 1314 / ERROR_PRIVILEGE_NOT_HELD`) as `DEGRADED_UNPRIVILEGED` on the Security channel rather than failing silently.

### 3. Shared Detection Engine & Mathematical Explainability
- **Curated Ruleset:**
  - `RULE-SEC-1102`: Windows Audit Log Cleared (CRITICAL)
  - `RULE-PROC-4688`: LOLBins Execution (PowerShell base64 downloaders, vssadmin shadow copy deletion, bitsadmin/certutil abuse, privilege escalation)
  - `RULE-SVC-7045`: Suspicious Service Installation (HIGH)
  - `RULE-NET-C2`: Suspicious Process Sockets & Known C2 Ports (4444, 1337, 5555, 6667)
  - `RULE-FIM-SUSP`: Sensitive Directory Integrity Modification (HIGH/CRITICAL)
- **Gaussian Z-Score Anomaly Engine:** Mathematically traceable anomaly scoring with per-endpoint dynamic baselines:
  $$\text{Z-Score} = \frac{\text{observed} - \mu}{\sigma}$$
  Every anomaly alert includes a plain-English explainable evidence breakdown.

### 4. CIS Benchmark (SCA) & Vulnerability Correlation
- **Security Configuration Assessment (SCA):** Automated compliance scanning against 10 CIS Microsoft Windows 11 Enterprise Benchmark controls with actionable remediation command-line guides.
- **Software Inventory & CVE Mapping:** Harvests installed applications from 64-bit, 32-bit, and User registry hives and correlates versions against known CVE advisories (e.g., CVE-2024-7971, CVE-2023-38831).

### 5. Kernel Driver Auditing & Rootkit Stealth Checks
- **Driver Auditing & BYOVD Detection:** Enumerates 420+ kernel drivers from `HKLM\SYSTEM\CurrentControlSet\Services` and flags known vulnerable drivers commonly abused in BYOVD attacks.
- **Hidden Process Detection:** Cross-checks high-level kernel API enumerations (`psutil`) against Win32 subsystem queries (`tasklist.exe`) to detect hidden or stealth processes.

### 6. Threat Intel & Air-Gapped Signature Bundles
- **Threat Intel Engine:** MalwareBazaar SHA-256 hash matching and in-memory YARA pattern scanning.
- **Air-Gapped Bundles:** One-click export and import of tamper-resistant signature bundles with cryptographic SHA-256 checksums for isolated, offline environments.

### 7. Controlled Active Response & Administrative Audit
- **Remote Containment Actions:** Workstation Locking, Process Termination by PID, Host Network Isolation (`ISOLATE_ENDPOINT`), Audible Warning Beeps, and User Account Disabling (`DISABLE_USER`).
- **Two-Person Rule & RBAC:** High-impact containment actions require the `admin` role; unauthorized analysts receive `403 Forbidden`.
- **Dry-Run Simulation Mode:** Enables safe testing of automated response policies without making system changes.
- **Immutable Audit Trail:** Logs all administrative actions, response decisions, and role elevations.

### 8. Wazuh-Style Dark Mode SOC Dashboard
- Modern React SPA with glassmorphism, responsive telemetry feeds, real-time WebSockets, and zero external runtime dependencies. Pre-compiled directly into `backend/app/static/` and served at `http://localhost:8000/`.

---

## 🚀 Quickstart Guide

### Option A: Standalone Mode (Single PC — Zero Configuration)

Run the unified platform launcher:
```powershell
# Open an elevated PowerShell prompt (Recommended)
cd "C:\path\to\my project"

# Launch Standalone Mode
python run_platform.py standalone
```

Open your browser and navigate to:
```
http://127.0.0.1:8000/
```

### Option B: Centralized Mode (Multiple PCs)

#### 1. Central Server Setup
```powershell
# Generate mTLS certificates (CA, Server, Agent)
python scripts/generate_certs.py --ip <SERVER_IP>

# Launch Central Management Server
python run_platform.py server
```

#### 2. Generate Enrollment Token
```powershell
curl -X POST "http://localhost:8000/api/enrollment/generate-token" `
     -H "Content-Type: application/json" `
     -d '{"endpoint_id": "REMOTE-PC-01", "hostname": "REMOTE-PC-01"}'
```

#### 3. Remote Endpoint Agent Setup
On the remote PC, place the `agent/` folder and certificates:
```powershell
# Run the Remote Endpoint Agent daemon
python run_platform.py agent
```

---

## 🧪 Automated Regression Test Suite

All 9 development phases are verified with automated test scripts that exit with code 0.

Run the master test suite to verify full platform integrity:
```powershell
python scripts/run_all_phase_tests.py
```

### Phase Verification Summary:
- **Phase 2:** Deployment Modes & Common Event Model (`scripts/test_phase2_modes_and_events.py`)
- **Phase 3:** Standalone Collector & In-Process Pipeline (`scripts/test_phase3_standalone_collector.py`)
- **Phase 4:** mTLS & Authenticated Remote Enrollment (`scripts/test_phase4_mtls_and_enrollment.py`)
- **Phase 5:** High-Fidelity Collection & Agent Spooling (`scripts/test_phase5_collection_and_spool.py`)
- **Phase 6:** Shared Detection Engine & Real Rules (`scripts/test_phase6_detection_engine.py`)
- **Phase 7:** Threat Intel & Air-Gapped Signature Bundles (`scripts/test_phase7_threat_intel_and_bundles.py`)
- **Phase 8:** Rootkit Auditor, CIS SCA & CVE Correlation (`scripts/test_phase8_rootkit_sca_and_cve.py`)
- **Phase 9:** Controlled Active Response, RBAC & Audit (`scripts/test_phase9_active_response_and_rbac.py`)
- **Phase 10:** Frontend SOC Dashboard & Production Readiness (`scripts/test_phase10_frontend_and_production.py`)

---

## 📖 Complete Documentation

For detailed production instructions, PKI architecture, firewall configurations, and operational workflows, refer to the [Production Deployment & Operations Guide](file:///c:/Users/Lenovo/Documents/my%20project/docs/DEPLOYMENT_GUIDE.md).

---

## 📄 License
Enterprise Security Platform — Apache 2.0 / Proprietary Production License.
