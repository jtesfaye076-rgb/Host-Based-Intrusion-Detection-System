import React from 'react';
import { Icons } from '../components/common/Icons';

interface ReportsViewProps {
  scaData: any;
  auditLogs: any[];
  endpoints: any[];
}

export const ReportsView: React.FC<ReportsViewProps> = ({
  scaData,
  auditLogs,
  endpoints,
}) => {
  const downloadJson = (data: any, filename: string) => {
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const exportAuditCsv = () => {
    if (!auditLogs || auditLogs.length === 0) {
      alert('No audit logs available to export.');
      return;
    }
    // Bug #3 fix: use correct API field names
    const headers = ['id', 'timestamp', 'actor_username', 'action', 'resource_type', 'resource_id', 'ip_address', 'details'];
    const rows = auditLogs.map(l => headers.map(h => {
      const val = l[h];
      if (h === 'details' && typeof val === 'object') return `"${JSON.stringify(val).replace(/"/g, '""')}"`;
      return `"${(val ?? '').toString().replace(/"/g, '""')}"`;
    }).join(','));
    const csvContent = [headers.join(','), ...rows].join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `hids_audit_trail_${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
      <div>
        <h1 style={{ fontSize: '13px', fontWeight: 700, color: 'var(--color-text-primary)' }}>
          Compliance & Security Audit Reports
        </h1>
        <p style={{ fontSize: '12px', color: 'var(--color-text-secondary)', marginTop: '1px' }}>
          Export forensic evidence, compliance benchmark assessments, and administrative audit trails
        </p>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: '10px' }}>
        {/* CIS Benchmark Report */}
        <div className="card" style={{ padding: '10px 12px', display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
          <div>
            <div style={{ fontWeight: 700, fontSize: '14px', color: 'var(--color-text-primary)', display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Icons.ClipboardCheck size={18} color="var(--color-primary)" />
              CIS Windows Benchmark Compliance Report
            </div>
            <p style={{ fontSize: '13px', color: 'var(--color-text-secondary)', marginTop: '4px', lineHeight: 1.5 }}>
              Generates a structured report containing CIS compliance scores, domain breakdowns, and remediation command-line guides.
            </p>
          </div>
          <button
            className="btn btn-secondary"
            style={{ marginTop: '16px' }}
            onClick={() => downloadJson(scaData, `cis_benchmark_report_${new Date().toISOString().slice(0, 10)}.json`)}
          >
            <Icons.Download size={14} /> Download Compliance JSON
          </button>
        </div>

        {/* Administrative Audit CSV */}
        <div className="card" style={{ padding: '10px 12px', display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
          <div>
            <div style={{ fontWeight: 700, fontSize: '14px', color: 'var(--color-text-primary)', display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Icons.History size={18} color="var(--color-success)" />
              Forensic Administrative Audit Trail
            </div>
            <p style={{ fontSize: '13px', color: 'var(--color-text-secondary)', marginTop: '4px', lineHeight: 1.5 }}>
              Exports immutable records of all response actions, authorizations, rule changes, and command dispatches.
            </p>
          </div>
          <button
            className="btn btn-secondary"
            style={{ marginTop: '16px' }}
            onClick={exportAuditCsv}
          >
            <Icons.Download size={14} /> Export Audit Trail (CSV)
          </button>
        </div>

        {/* Endpoint Telemetry Snapshot */}
        <div className="card" style={{ padding: '10px 12px', display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
          <div>
            <div style={{ fontWeight: 700, fontSize: '14px', color: 'var(--color-text-primary)', display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Icons.Server size={18} color="var(--color-info)" />
              Endpoint Telemetry Snapshot
            </div>
            <p style={{ fontSize: '13px', color: 'var(--color-text-secondary)', marginTop: '4px', lineHeight: 1.5 }}>
              Exports full endpoint hardware, statistical baseline profiles, OS versions, and network addresses.
            </p>
          </div>
          <button
            className="btn btn-secondary"
            style={{ marginTop: '16px' }}
            onClick={() => downloadJson(endpoints, `endpoints_telemetry_${new Date().toISOString().slice(0, 10)}.json`)}
          >
            <Icons.Download size={14} /> Download Endpoints Snapshot
          </button>
        </div>
      </div>
    </div>
  );
};
