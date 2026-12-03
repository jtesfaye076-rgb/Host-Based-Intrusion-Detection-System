import React, { useState } from 'react';
import { Icons } from '../components/common/Icons';

interface EventsViewProps {
  logs: any[];
  filterChannel: string;
  onFilterChange: (channel: string) => void;
  onRefresh: () => void;
}

export const EventsView: React.FC<EventsViewProps> = ({
  logs,
  filterChannel,
  onFilterChange,
  onRefresh,
}) => {
  const [searchTerm, setSearchTerm] = useState('');

  const filteredLogs = logs.filter(log => {
    const term = searchTerm.toLowerCase();
    const msg = (log.message || '').toLowerCase();
    const id = String(log.event_id || '');
    const ch = (log.channel || '').toLowerCase();
    return msg.includes(term) || id.includes(term) || ch.includes(term);
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
      <div className="page-header">
        <div>
          <h1 style={{ fontSize: '13px', fontWeight: 700, color: 'var(--color-text-primary)' }}>
            Windows Security & System Event Logs
          </h1>
          <p style={{ fontSize: '12px', color: 'var(--color-text-secondary)', marginTop: '1px' }}>
            Real OS audit events (Logons 4624/4625, Process executions 4688, Service changes 7036/7045)
          </p>
        </div>

        <button className="btn btn-secondary" onClick={onRefresh}>
          <Icons.Refresh size={14} /> Refresh Logs
        </button>
      </div>

      {/* Filter and Search Bar */}
      <div className="card" style={{ padding: '8px 10px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', gap: '6px' }}>
          {['All', 'Security', 'System', 'Application'].map(ch => (
            <button
              key={ch}
              className={`btn btn-sm ${filterChannel === ch ? 'btn-primary' : 'btn-secondary'}`}
              onClick={() => onFilterChange(ch)}
            >
              {ch}
            </button>
          ))}
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', maxWidth: '320px', width: '100%' }}>
          <input
            type="text"
            className="input"
            placeholder="Search events by ID or message..."
            value={searchTerm}
            onChange={e => setSearchTerm(e.target.value)}
          />
        </div>
      </div>

      {/* Events Table */}
      <div className="table-container">
        <table className="table">
          <thead>
            <tr>
              <th>Time</th>
              <th>Channel</th>
              <th>Event ID</th>
              <th>Severity</th>
              <th>Host Endpoint</th>
              <th>Audit Message Content</th>
            </tr>
          </thead>
          <tbody>
            {filteredLogs.map(log => (
              <tr key={log.id}>
                <td className="font-mono" style={{ whiteSpace: 'nowrap', fontSize: '12px' }}>
                  {new Date(log.time_generated).toLocaleTimeString()}
                </td>
                <td>
                  <span className={`badge ${log.channel === 'Security' ? 'badge-blue' : 'badge-neutral'}`}>
                    {log.channel}
                  </span>
                </td>
                <td>
                  <span className="badge badge-neutral font-mono" style={{ fontWeight: 700 }}>
                    {log.event_id}
                  </span>
                </td>
                <td>
                  <span className={`badge ${log.level === 'Error' || log.level === 'Critical' ? 'badge-critical' : log.level === 'Warning' ? 'badge-warning' : 'badge-clean'}`}>
                    {log.level || 'Info'}
                  </span>
                </td>
                <td className="font-mono" style={{ fontSize: '12px' }}>{log.endpoint_id}</td>
                <td style={{ maxWidth: '450px', textOverflow: 'ellipsis', overflow: 'hidden', whiteSpace: 'nowrap', color: 'var(--color-text-secondary)' }} title={log.message}>
                  {log.message}
                </td>
              </tr>
            ))}
            {filteredLogs.length === 0 && (
              <tr>
                <td colSpan={6} style={{ padding: '10px 12px', textAlign: 'center', color: 'var(--color-text-muted)' }}>
                  No Windows event records found matching filter.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
