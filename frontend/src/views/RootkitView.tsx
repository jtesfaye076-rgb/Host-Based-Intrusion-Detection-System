import React from 'react';
import { Icons } from '../components/common/Icons';

interface RootkitViewProps {
  rootkitData: any;
  scanning: boolean;
  onRefresh: () => void;
}

export const RootkitView: React.FC<RootkitViewProps> = ({
  rootkitData,
  scanning,
  onRefresh,
}) => {
  const hiddenCount = (rootkitData?.hidden_processes || []).length;
  const vulnerableDrivers = rootkitData?.vulnerable_drivers_detected || [];
  const driversList = rootkitData?.audited_drivers || [];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
      <div className="page-header">
        <div>
          <h1 style={{ fontSize: '13px', fontWeight: 700, color: 'var(--color-text-primary)' }}>
            Kernel Drivers & Rootkit Detection Auditor
          </h1>
          <p style={{ fontSize: '12px', color: 'var(--color-text-secondary)', marginTop: '1px' }}>
            Cross-checks kernel process structures against Win32 subsystem and audits 420+ drivers for BYOVD exploits
          </p>
        </div>

        <button className="btn btn-primary" onClick={onRefresh} disabled={scanning}>
          <Icons.HardDrive size={14} /> {scanning ? 'Auditing Drivers...' : 'Audit Kernel Drivers'}
        </button>
      </div>

      {/* Diagnostics Cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))', gap: '10px' }}>
        {/* Hidden Processes */}
        <div className="card" style={{ padding: '8px 12px' }}>
          <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--color-text-secondary)', textTransform: 'uppercase' }}>
            Hidden Process Cross-Check
          </div>
          <div
            style={{
              fontSize: '14px',
              fontWeight: 800,
              marginTop: '4px',
              color: hiddenCount === 0 ? 'var(--color-success)' : 'var(--color-critical)',
            }}
          >
            {hiddenCount === 0 ? '0 Hidden Processes' : `${hiddenCount} Hidden PIDs Detected`}
          </div>
          <div style={{ fontSize: '11px', color: 'var(--color-text-muted)', marginTop: '4px' }}>
            psutil API vs tasklist.exe Win32 cross-validation
          </div>
        </div>

        {/* BYOVD Exploits */}
        <div className="card" style={{ padding: '8px 12px' }}>
          <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--color-text-secondary)', textTransform: 'uppercase' }}>
            BYOVD Driver Posture
          </div>
          <div
            style={{
              fontSize: '14px',
              fontWeight: 800,
              marginTop: '4px',
              color: vulnerableDrivers.length === 0 ? 'var(--color-success)' : 'var(--color-critical)',
            }}
          >
            {vulnerableDrivers.length === 0 ? 'Clean (0 Abused Drivers)' : `${vulnerableDrivers.length} Vulnerable Drivers!`}
          </div>
          <div style={{ fontSize: '11px', color: 'var(--color-text-muted)', marginTop: '4px' }}>
            Matched against known LOLDrivers signatures
          </div>
        </div>

        {/* Total Drivers Registered */}
        <div className="card" style={{ padding: '8px 12px' }}>
          <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--color-text-secondary)', textTransform: 'uppercase' }}>
            Registered Kernel Drivers
          </div>
          <div style={{ fontSize: '13px', fontWeight: 800, color: 'var(--color-primary)', marginTop: '4px' }} className="font-mono">
            {driversList.length} Drivers
          </div>
          <div style={{ fontSize: '11px', color: 'var(--color-text-muted)', marginTop: '4px' }}>
            HKLM\SYSTEM\CurrentControlSet\Services
          </div>
        </div>
      </div>

      {/* Audited Kernel Drivers Table */}
      <div className="card" style={{ display: 'flex', flexDirection: 'column' }}>
        <div className="card-header">
          <div>
            <div style={{ fontWeight: 600, fontSize: '13px', color: 'var(--color-text-primary)' }}>
              Audited Windows Kernel Drivers ({driversList.length})
            </div>
            <div style={{ fontSize: '12px', color: 'var(--color-text-secondary)' }}>
              Registry-resident kernel service binaries and load configurations
            </div>
          </div>
        </div>

        <div style={{ maxHeight: '450px', overflowY: 'auto' }}>
          <table className="table">
            <thead>
              <tr>
                <th>Driver Service Name</th>
                <th>Display Name</th>
                <th>Image Path</th>
                <th>Start Type</th>
                <th>Security Posture</th>
              </tr>
            </thead>
            <tbody>
              {driversList.slice(0, 100).map((d: any, idx: number) => (
                <tr key={idx}>
                  <td className="font-mono" style={{ fontWeight: 700, fontSize: '12px' }}>
                    {d.name}
                  </td>
                  <td>{d.display_name || d.name}</td>
                  <td className="font-mono" style={{ fontSize: '12px', maxWidth: '320px', textOverflow: 'ellipsis', overflow: 'hidden', whiteSpace: 'nowrap' }}>
                    {d.image_path || 'system32\\drivers'}
                  </td>
                  <td>
                    <span className="badge badge-neutral">{d.start_type || 'SYSTEM'}</span>
                  </td>
                  <td>
                    <span className={`badge ${d.is_vulnerable ? 'badge-critical' : 'badge-clean'}`}>
                      {d.is_vulnerable ? 'KNOWN_VULNERABLE' : 'VERIFIED_CLEAN'}
                    </span>
                  </td>
                </tr>
              ))}
              {driversList.length === 0 && (
                <tr>
                  <td colSpan={5} style={{ padding: '10px 12px', textAlign: 'center', color: 'var(--color-text-muted)' }}>
                    Click "Audit Kernel Drivers" above to scan system driver registry.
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
