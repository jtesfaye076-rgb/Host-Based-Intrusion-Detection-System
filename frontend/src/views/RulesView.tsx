import React from 'react';

export const RulesView: React.FC = () => {
  const rules = [
    {
      id: 'RULE-SEC-1102',
      name: 'Windows Audit Log Cleared (Tamper Detection)',
      severity: 'CRITICAL',
      source: 'Windows Security Event Log (Event ID 1102 / 104)',
      description: 'Detects deliberate clearing of the Windows Security audit log by adversaries attempting to erase attack footprints.',
      action: 'Generates Critical Anomaly, Triggers Correlated Incident, Prompts Workstation Lock',
    },
    {
      id: 'RULE-PROC-4688',
      name: 'Suspicious Process Creation & LOLBins Abuse',
      severity: 'HIGH',
      source: 'Process Execution Audit (Event ID 4688 & Process Telemetry)',
      description: 'Identifies Living-off-the-Land Binaries execution, including PowerShell encoded commands, vssadmin shadow deletion, certutil/bitsadmin downloaders, and unauthorized privilege enumeration (whoami /priv).',
      action: 'Generates High Anomaly, Computes Process Z-Score, Prompts PID Termination',
    },
    {
      id: 'RULE-SVC-7045',
      name: 'Unauthorized Windows Service Installed',
      severity: 'HIGH',
      source: 'System Event Log (Event ID 7045 & Service Monitor)',
      description: 'Detects the creation of new Windows services often leveraged by persistence backdoors, rootkits, and remote access trojans.',
      action: 'Generates High Anomaly, Prompts Service Inspection & Host Containment',
    },
    {
      id: 'RULE-NET-C2',
      name: 'Suspicious Network Socket / Reverse Shell',
      severity: 'CRITICAL',
      source: 'Socket Monitor & Network Telemetry',
      description: 'Flags cmd.exe or powershell.exe establishing outbound TCP connections to external IP addresses or known C2 ports (4444, 1337, 5555, 6667).',
      action: 'Generates Critical Alert, Prompts Network Endpoint Isolation',
    },
    {
      id: 'RULE-FIM-SUSP',
      name: 'Sensitive File Integrity Deviation',
      severity: 'CRITICAL',
      source: 'Cryptographic SHA-256 FIM Collector',
      description: 'Detects modification, tampering, or deletion of protected system binaries and critical configuration files.',
      action: 'Calculates Unified Diff, Prompts Baseline Restore or Quarantine',
    },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
      <div>
        <h1 style={{ fontSize: '13px', fontWeight: 700, color: 'var(--color-text-primary)' }}>
          Active Threat Detection Ruleset
        </h1>
        <p style={{ fontSize: '12px', color: 'var(--color-text-secondary)', marginTop: '1px' }}>
          Curated host intrusion detection rules evaluated in real time across the unified event pipeline
        </p>
      </div>

      <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
        {rules.map(r => (
          <div key={r.id} className="card" style={{ padding: '10px 12px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <span className={`badge ${r.severity === 'CRITICAL' ? 'badge-critical' : 'badge-warning'}`}>
                  {r.severity}
                </span>
                <span className="font-mono" style={{ fontWeight: 700, fontSize: '14px', color: 'var(--color-primary)' }}>
                  {r.id}
                </span>
                <span className="badge badge-clean">ACTIVE</span>
              </div>
              <span style={{ fontSize: '12px', color: 'var(--color-text-muted)' }}>{r.source}</span>
            </div>

            <div style={{ fontWeight: 700, fontSize: '14px', color: 'var(--color-text-primary)', marginTop: '4px' }}>
              {r.name}
            </div>

            <p style={{ fontSize: '13px', color: 'var(--color-text-secondary)', marginTop: '4px', lineHeight: 1.4 }}>
              {r.description}
            </p>

            <div
              style={{
                marginTop: '4px',
                padding: '8px 12px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'var(--color-surface-elevated)',
                border: '1px solid var(--color-border)',
                fontSize: '12px',
                color: 'var(--color-text-secondary)',
              }}
            >
              <strong style={{ color: 'var(--color-text-primary)' }}>Automated Response Trigger: </strong>
              {r.action}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
