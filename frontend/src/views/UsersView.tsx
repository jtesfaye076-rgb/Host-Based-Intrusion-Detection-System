import React from 'react';

interface UsersViewProps {
  actingRole: 'admin' | 'analyst';
  onRoleChange: (role: 'admin' | 'analyst') => void;
}

export const UsersView: React.FC<UsersViewProps> = ({
  actingRole,
  onRoleChange,
}) => {
  const users = [
    { username: 'admin', email: 'admin@sentinel.local', role: 'admin', description: 'Full SOC Administrator. Authorized to approve host isolation, user disabling, and rule deployment.' },
    { username: 'analyst', email: 'analyst@sentinel.local', role: 'analyst', description: 'Tier-1 Security Analyst. Authorized to inspect telemetry, acknowledge alerts, and trigger non-destructive diagnostics.' },
  ];

  const permissions = [
    { permission: 'View Real-Time OS Telemetry & Logs', analyst: true, admin: true },
    { permission: 'Acknowledge & Resolve Behavioral Anomalies', analyst: true, admin: true },
    { permission: 'Trigger On-Demand Scans (SCA, Software, Rootkit)', analyst: true, admin: true },
    { permission: 'Export Air-Gapped Signature Bundles', analyst: true, admin: true },
    { permission: 'Approve Workstation Lock / Beep Containment', analyst: true, admin: true },
    { permission: 'Approve Host Isolation (ISOLATE_ENDPOINT)', analyst: false, admin: true },
    { permission: 'Disable User Account (DISABLE_USER)', analyst: false, admin: true },
    { permission: 'Import Air-Gapped Signature Bundles', analyst: false, admin: true },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
      <div>
        <h1 style={{ fontSize: '13px', fontWeight: 700, color: 'var(--color-text-primary)' }}>
          User Accounts & Role-Based Access Control (RBAC)
        </h1>
        <p style={{ fontSize: '12px', color: 'var(--color-text-secondary)', marginTop: '1px' }}>
          Enforces Two-Person Rules and least-privilege authorization policies across security responders
        </p>
      </div>

      {/* Active Session Switcher Card */}
      <div className="card" style={{ padding: '8px 12px', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <span style={{ fontSize: '12px', fontWeight: 600, color: 'var(--color-text-secondary)', textTransform: 'uppercase' }}>
            Current Active Session Role:
          </span>
          <div style={{ fontWeight: 700, fontSize: '13px', color: 'var(--color-text-primary)', marginTop: '2px' }}>
            {actingRole === 'admin' ? 'Administrator (Full Authorization)' : 'Tier-1 Analyst (Restricted)'}
          </div>
        </div>

        <div style={{ display: 'flex', gap: '8px' }}>
          <button
            className={`btn ${actingRole === 'admin' ? 'btn-primary' : 'btn-secondary'}`}
            onClick={() => onRoleChange('admin')}
          >
            Act as Admin
          </button>
          <button
            className={`btn ${actingRole === 'analyst' ? 'btn-primary' : 'btn-secondary'}`}
            onClick={() => onRoleChange('analyst')}
          >
            Act as Analyst
          </button>
        </div>
      </div>

      {/* Users List */}
      <div className="table-container">
        <table className="table">
          <thead>
            <tr>
              <th>Operator Username</th>
              <th>Email Address</th>
              <th>Assigned Role</th>
              <th>Authorization Scope</th>
            </tr>
          </thead>
          <tbody>
            {users.map((u, idx) => (
              <tr key={idx}>
                <td style={{ fontWeight: 700 }}>{u.username}</td>
                <td className="font-mono" style={{ fontSize: '12px' }}>{u.email}</td>
                <td>
                  <span className={`badge ${u.role === 'admin' ? 'badge-medium' : 'badge-blue'}`}>
                    {u.role.toUpperCase()}
                  </span>
                </td>
                <td style={{ fontSize: '13px', color: 'var(--color-text-secondary)' }}>{u.description}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Permissions Matrix */}
      <div className="card" style={{ display: 'flex', flexDirection: 'column' }}>
        <div className="card-header">
          <div>
            <div style={{ fontWeight: 600, fontSize: '13px', color: 'var(--color-text-primary)' }}>
              Least-Privilege RBAC Permissions Matrix
            </div>
            <div style={{ fontSize: '12px', color: 'var(--color-text-secondary)' }}>
              Two-person authorization rules enforced on critical containment commands
            </div>
          </div>
        </div>

        <div className="table-container" style={{ border: 'none', borderRadius: 0 }}>
          <table className="table">
            <thead>
              <tr>
                <th>Security Action / Containment Capability</th>
                <th style={{ textAlign: 'center', width: '120px' }}>Analyst</th>
                <th style={{ textAlign: 'center', width: '120px' }}>Administrator</th>
              </tr>
            </thead>
            <tbody>
              {permissions.map((p, idx) => (
                <tr key={idx}>
                  <td style={{ fontWeight: 500 }}>{p.permission}</td>
                  <td style={{ textAlign: 'center' }}>
                    <span className={`badge ${p.analyst ? 'badge-clean' : 'badge-critical'}`}>
                      {p.analyst ? 'ALLOWED' : 'FORBIDDEN'}
                    </span>
                  </td>
                  <td style={{ textAlign: 'center' }}>
                    <span className="badge badge-clean">ALLOWED</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
