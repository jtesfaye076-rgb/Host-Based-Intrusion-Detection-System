import React, { useState } from 'react';
import { Icons } from '../components/common/Icons';

interface AuditViewProps {
  auditLogs: any[];
  onRefresh: () => void;
}

export const AuditView: React.FC<AuditViewProps> = ({
  auditLogs,
  onRefresh,
}) => {
  const [searchTerm, setSearchTerm] = useState('');
  const [roleFilter, setRoleFilter] = useState('ALL');

  // Bug #2 fix: use correct API field names (actor_username, action, resource_type, resource_id, details)
  const filteredLogs = auditLogs.filter(log => {
    const term = searchTerm.toLowerCase();
    const actor   = (log.actor_username || '').toLowerCase();
    const action  = (log.action || '').toLowerCase();
    const resType = (log.resource_type || '').toLowerCase();
    const resId   = (log.resource_id || '').toLowerCase();
    const details = typeof log.details === 'object'
      ? JSON.stringify(log.details).toLowerCase()
      : (log.details || '').toLowerCase();

    const matchesSearch = actor.includes(term) || action.includes(term) || resType.includes(term) || resId.includes(term) || details.includes(term);
    // Role filter: check actor_username or action contains role keyword
    const matchesRole = roleFilter === 'ALL'
      || actor.includes(roleFilter.toLowerCase())
      || action.toLowerCase().includes(roleFilter.toLowerCase());
    return matchesSearch && matchesRole;
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
      <div className="page-header">
        <div>
          <h1 style={{ fontSize: '13px', fontWeight: 700, color: 'var(--color-text-primary)' }}>
            Administrative Audit Trail & SOC Action Log
          </h1>
          <p style={{ fontSize: '12px', color: 'var(--color-text-secondary)', marginTop: '1px' }}>
            Immutable forensic log recording all remediation approvals, command dispatches, and role elevations
          </p>
        </div>

        <button className="btn btn-secondary" onClick={onRefresh}>
          <Icons.Refresh size={14} /> Refresh Audit Log
        </button>
      </div>

      {/* Filter and Search Bar */}
      <div className="card" style={{ padding: '8px 10px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' }}>
        <div style={{ display: 'flex', gap: '6px' }}>
          {['ALL', 'admin', 'analyst', 'system'].map(r => (
            <button
              key={r}
              className={`btn btn-sm ${roleFilter === r ? 'btn-primary' : 'btn-secondary'}`}
              onClick={() => setRoleFilter(r)}
            >
              {r.toUpperCase()}
            </button>
          ))}
        </div>

        <div style={{ width: '280px' }}>
          <input
            type="text"
            className="input"
            placeholder="Search by actor, action, or target..."
            value={searchTerm}
            onChange={e => setSearchTerm(e.target.value)}
          />
        </div>
      </div>

      {/* Audit Log Table */}
      <div className="table-container">
        <table className="table">
          <thead>
            <tr>
              <th>Timestamp</th>
              <th>Actor</th>
              <th>Role</th>
              <th>Action Type</th>
              <th>Target Host</th>
              <th>Decision / Status</th>
              <th>Action Details</th>
            </tr>
          </thead>
          <tbody>
            {filteredLogs.map((log, idx) => (
              <tr key={log.id || idx}>
                <td className="font-mono" style={{ whiteSpace: 'nowrap', fontSize: '12px' }}>
                  {new Date(log.timestamp).toLocaleString()}
                </td>
                <td style={{ fontWeight: 600 }}>{log.actor_username || '—'}</td>
                <td>
                  <span className={`badge ${(log.actor_username || '').includes('admin') || (log.actor_username || '').includes('DIRECTOR') ? 'badge-medium' : 'badge-blue'}`}>
                    {(log.actor_username || '').includes('SYSTEM') ? 'SYSTEM' : (log.actor_username || '').includes('DIRECTOR') || (log.actor_username || '').includes('admin') ? 'ADMIN' : 'ANALYST'}
                  </span>
                </td>
                <td className="font-mono" style={{ fontSize: '12px' }}>{log.action || '—'}</td>
                <td className="font-mono" style={{ fontSize: '12px' }}>{log.resource_id || log.resource_type || 'LOCAL'}</td>
                <td>
                  <span className={`badge ${
                    (log.action || '').includes('REJECTED') || (log.action || '').includes('FAILED') ? 'badge-critical' :
                    (log.action || '').includes('APPROVED') || (log.action || '').includes('EXECUTED') || (log.action || '').includes('ENROLLED') ? 'badge-clean' :
                    'badge-neutral'
                  }`}>
                    {(log.action || '').includes('REJECTED') || (log.action || '').includes('FAILED') ? 'DENIED' :
                     (log.action || '').includes('APPROVED') || (log.action || '').includes('EXECUTED') ? 'APPROVED' :
                     'RECORDED'}
                  </span>
                </td>
                <td style={{ fontSize: '12px', color: 'var(--color-text-secondary)', maxWidth: '300px' }}>
                  {typeof log.details === 'object'
                    ? Object.entries(log.details || {}).map(([k,v]) => `${k}: ${v}`).join(', ')
                    : (log.details || '—')}
                </td>
              </tr>
            ))}
            {filteredLogs.length === 0 && (
              <tr>
                <td colSpan={7} style={{ padding: '10px 12px', textAlign: 'center', color: 'var(--color-text-muted)' }}>
                  No audit trail records found matching filter.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
