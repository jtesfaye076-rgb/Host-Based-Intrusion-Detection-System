import React, { useState } from 'react';
import { Icons } from '../components/common/Icons';

interface VulnerabilitiesViewProps {
  softwareList: any[];
  vulnerabilities: any[];
  scanning: boolean;
  onScanSoftware: () => void;
  onRefresh: () => void;
}

export const VulnerabilitiesView: React.FC<VulnerabilitiesViewProps> = ({
  softwareList,
  vulnerabilities,
  scanning,
  onScanSoftware,
  onRefresh,
}) => {
  const [searchTerm, setSearchTerm] = useState('');

  const filteredSoftware = softwareList.filter(s => {
    const term = searchTerm.toLowerCase();
    const name = (s.name || '').toLowerCase();
    const pub = (s.publisher || '').toLowerCase();
    return name.includes(term) || pub.includes(term);
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
      <div className="page-header">
        <div>
          <h1 style={{ fontSize: '13px', fontWeight: 700, color: 'var(--color-text-primary)' }}>
            Software Inventory & Correlated CVE Vulnerabilities
          </h1>
          <p style={{ fontSize: '12px', color: 'var(--color-text-secondary)', marginTop: '1px' }}>
            Audits installed software from 64-bit, 32-bit, and User registry hives and correlates with CVE advisories
          </p>
        </div>

        <div style={{ display: 'flex', gap: '8px' }}>
          <button className="btn btn-secondary" onClick={onRefresh}>
            <Icons.Refresh size={14} /> Refresh
          </button>
          <button className="btn btn-primary" onClick={onScanSoftware} disabled={scanning}>
            <Icons.Package size={14} /> {scanning ? 'Scanning Registry...' : 'Scan Registry Software'}
          </button>
        </div>
      </div>

      {/* Correlated High/Critical Vulnerabilities Section */}
      {vulnerabilities.length > 0 && (
        <div className="card" style={{ padding: '10px 12px', borderLeft: '4px solid var(--color-critical)' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px' }}>
            <div>
              <div style={{ fontWeight: 700, fontSize: '15px', color: 'var(--color-critical)', display: 'flex', alignItems: 'center', gap: '8px' }}>
                <Icons.ShieldAlert size={18} color="var(--color-critical)" />
                Correlated Known Vulnerabilities ({vulnerabilities.length} Found)
              </div>
              <div style={{ fontSize: '12px', color: 'var(--color-text-secondary)', marginTop: '2px' }}>
                Advisories matched against detected package versions on this endpoint
              </div>
            </div>
            <span className="badge badge-critical">ACTION RECOMMENDED</span>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(260px, 1fr))', gap: '10px' }}>
            {vulnerabilities.map(v => (
              <div
                key={v.id}
                style={{
                  padding: '8px 10px',
                  borderRadius: 'var(--radius-md)',
                  backgroundColor: 'var(--color-surface-elevated)',
                  border: '1px solid var(--color-border)',
                }}
              >
                <div className="page-header">
                  <span className="font-mono" style={{ fontWeight: 700, color: 'var(--color-critical)', fontSize: '14px' }}>
                    {v.cve_id}
                  </span>
                  <span className={`badge ${v.cvss_score >= 9.0 ? 'badge-critical' : 'badge-warning'}`}>
                    CVSS {v.cvss_score} ({v.severity})
                  </span>
                </div>

                <div style={{ fontSize: '13px', fontWeight: 600, color: 'var(--color-text-primary)', marginTop: '4px' }}>
                  Target: {v.software_name} (Installed: {v.installed_version})
                </div>

                <p style={{ fontSize: '12px', color: 'var(--color-text-secondary)', marginTop: '4px', lineHeight: 1.4 }}>
                  {v.description}
                </p>

                <div
                  style={{
                    marginTop: '4px',
                    padding: '8px 10px',
                    borderRadius: 'var(--radius-sm)',
                    backgroundColor: 'var(--color-surface)',
                    border: '1px solid var(--color-border)',
                    fontSize: '12px',
                    color: 'var(--color-primary)',
                  }}
                >
                  <strong>Remediation:</strong> {v.remediation}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Software Inventory Table */}
      <div className="card" style={{ display: 'flex', flexDirection: 'column' }}>
        <div className="card-header">
          <div>
            <div style={{ fontWeight: 600, fontSize: '13px', color: 'var(--color-text-primary)' }}>
              Installed Applications ({filteredSoftware.length} / {softwareList.length})
            </div>
            <div style={{ fontSize: '12px', color: 'var(--color-text-secondary)' }}>
              Genuine software discovered across Windows Registry hives
            </div>
          </div>

          <div style={{ width: '260px' }}>
            <input
              type="text"
              className="input"
              placeholder="Search by package or publisher..."
              value={searchTerm}
              onChange={e => setSearchTerm(e.target.value)}
              style={{ padding: '5px 10px', fontSize: '12px' }}
            />
          </div>
        </div>

        <div style={{ maxHeight: '450px', overflowY: 'auto' }}>
          <table className="table">
            <thead>
              <tr>
                <th>Package Name</th>
                <th>Version</th>
                <th>Publisher / Vendor</th>
                <th>Architecture</th>
                <th>Install Date</th>
              </tr>
            </thead>
            <tbody>
              {filteredSoftware.map((s, idx) => (
                <tr key={idx}>
                  <td style={{ fontWeight: 600 }}>{s.name}</td>
                  <td className="font-mono" style={{ fontSize: '12px' }}>{s.version || 'N/A'}</td>
                  <td style={{ color: 'var(--color-text-secondary)' }}>{s.publisher || 'Unknown'}</td>
                  <td>
                    <span className="badge badge-neutral">{s.architecture || 'x64'}</span>
                  </td>
                  <td className="font-mono" style={{ fontSize: '12px' }}>{s.install_date || 'N/A'}</td>
                </tr>
              ))}
              {filteredSoftware.length === 0 && (
                <tr>
                  <td colSpan={5} style={{ padding: '10px 12px', textAlign: 'center', color: 'var(--color-text-muted)' }}>
                    No software records found. Click "Scan Registry Software" to audit host.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
