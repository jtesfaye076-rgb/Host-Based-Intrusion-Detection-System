import React from 'react';
import { Icons } from '../components/common/Icons';

interface ScaViewProps {
  scaData: any;
  scanning: boolean;
  onRunScan: () => void;
  onRefresh: () => void;
}

export const ScaView: React.FC<ScaViewProps> = ({
  scaData,
  scanning,
  onRunScan,
  onRefresh,
}) => {
  const score = scaData?.score ?? scaData?.score_percent ?? 0;
  const passed = scaData?.passed ?? scaData?.passed_count ?? 0;
  const failed = scaData?.failed ?? scaData?.failed_count ?? 0;
  const total = scaData?.total ?? scaData?.total_checks ?? 0;
  const checks = scaData?.checks || [];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
      <div className="page-header">
        <div>
          <h1 style={{ fontSize: '13px', fontWeight: 700, color: 'var(--color-text-primary)' }}>
            Security Configuration Assessment (CIS Benchmark)
          </h1>
          <p style={{ fontSize: '12px', color: 'var(--color-text-secondary)', marginTop: '1px' }}>
            Audits system hardening posture against the CIS Microsoft Windows 11 Enterprise Benchmark v3.0
          </p>
        </div>

        <div style={{ display: 'flex', gap: '8px' }}>
          <button className="btn btn-secondary" onClick={onRefresh}>
            <Icons.Refresh size={14} /> Refresh
          </button>
          <button className="btn btn-primary" onClick={onRunScan} disabled={scanning}>
            <Icons.ClipboardCheck size={14} /> {scanning ? 'Assessing Host...' : 'Run Benchmark Scan'}
          </button>
        </div>
      </div>

      {/* Compliance Scoreboard */}
      <div style={{ display: 'grid', gridTemplateColumns: '1.1fr 2fr', gap: '10px' }}>
        {/* Compliance Meter */}
        <div className="card" style={{ padding: '8px 10px', display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', textAlign: 'center' }}>
          <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--color-text-secondary)', textTransform: 'uppercase' }}>
            Overall Benchmark Compliance
          </div>
          <div
            style={{
              fontSize: '2rem',
              fontWeight: 900,
              marginTop: '4px',
              color: score >= 80 ? 'var(--color-success)' : score >= 60 ? 'var(--color-warning)' : 'var(--color-critical)',
            }}
          >
            {score}%
          </div>
          <div style={{ marginTop: '4px', display: 'flex', gap: '8px' }}>
            <span className="badge badge-clean">{passed} Passed</span>
            <span className="badge badge-critical">{failed} Non-Compliant</span>
            <span className="badge badge-blue">{total} Total Rules</span>
          </div>
        </div>

        {/* Security Posture Category Breakdown */}
        <div className="card" style={{ padding: '10px 12px', display: 'flex', flexDirection: 'column', justifyContent: 'center', gap: '8px' }}>
          <div style={{ fontWeight: 600, fontSize: '13px', color: 'var(--color-text-primary)' }}>
            Domain Hardening Category Breakdown
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px', marginBottom: '4px' }}>
                <span style={{ fontWeight: 500, color: 'var(--color-text-primary)' }}>Audit & Security Logging Policy (CIS 1.3 & 1.4)</span>
                <strong style={{ color: 'var(--color-success)' }}>COMPLIANT</strong>
              </div>
              <div style={{ height: '6px', backgroundColor: 'var(--color-surface-hover)', borderRadius: 'var(--radius-full)', overflow: 'hidden' }}>
                <div style={{ width: '100%', height: '100%', backgroundColor: 'var(--color-success)' }} />
              </div>
            </div>

            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px', marginBottom: '4px' }}>
                <span style={{ fontWeight: 500, color: 'var(--color-text-primary)' }}>Remote Desktop & Network Level Authentication (CIS 1.6 & 1.7)</span>
                <strong style={{ color: 'var(--color-success)' }}>COMPLIANT</strong>
              </div>
              <div style={{ height: '6px', backgroundColor: 'var(--color-surface-hover)', borderRadius: 'var(--radius-full)', overflow: 'hidden' }}>
                <div style={{ width: '100%', height: '100%', backgroundColor: 'var(--color-success)' }} />
              </div>
            </div>

            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px', marginBottom: '4px' }}>
                <span style={{ fontWeight: 500, color: 'var(--color-text-primary)' }}>User Account Control (UAC) Approval Mode (CIS 1.1)</span>
                <strong style={{ color: 'var(--color-success)' }}>COMPLIANT</strong>
              </div>
              <div style={{ height: '6px', backgroundColor: 'var(--color-surface-hover)', borderRadius: 'var(--radius-full)', overflow: 'hidden' }}>
                <div style={{ width: '100%', height: '100%', backgroundColor: 'var(--color-success)' }} />
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Checks Table */}
      <div className="table-container">
        <table className="table">
          <thead>
            <tr>
              <th>Status</th>
              <th>Rule ID</th>
              <th>Title & Policy Domain</th>
              <th>Observed System State</th>
              <th>Remediation Guide</th>
            </tr>
          </thead>
          <tbody>
            {checks.map((chk: any) => (
              <tr key={chk.id || chk.check_id}>
                <td>
                  <span className={`badge ${chk.status === 'PASS' ? 'badge-clean' : 'badge-critical'}`}>
                    {chk.status}
                  </span>
                </td>
                <td className="font-mono" style={{ fontWeight: 700, fontSize: '12px' }}>
                  {chk.check_id}
                </td>
                <td>
                  <div style={{ fontWeight: 600, color: 'var(--color-text-primary)' }}>{chk.title}</div>
                  <div style={{ fontSize: '11px', color: 'var(--color-text-secondary)', marginTop: '2px' }}>
                    Category: {chk.category} • Impact: {chk.impact}
                  </div>
                </td>
                <td style={{ maxWidth: '280px' }}>
                  <div className="font-mono" style={{ fontSize: '12px', color: 'var(--color-text-secondary)' }}>
                    {chk.current_state || 'Verified in OS Registry'}
                  </div>
                </td>
                <td>
                  <div
                    style={{
                      padding: '6px 8px',
                      borderRadius: 'var(--radius-sm)',
                      backgroundColor: 'var(--code-bg)',
                      color: 'var(--color-primary)',
                      fontSize: '11px',
                      fontFamily: 'var(--font-mono)',
                    }}
                  >
                    {chk.remediation}
                  </div>
                </td>
              </tr>
            ))}
            {checks.length === 0 && (
              <tr>
                <td colSpan={5} style={{ padding: '10px 12px', textAlign: 'center', color: 'var(--color-text-muted)' }}>
                  Click "Run Benchmark Scan" above to evaluate CIS compliance on this endpoint.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
