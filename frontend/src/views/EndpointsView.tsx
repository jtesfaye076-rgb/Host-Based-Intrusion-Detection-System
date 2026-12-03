import React, { useState } from 'react';
import { Icons } from '../components/common/Icons';

interface EndpointsViewProps {
  endpoints: any[];
  onRefresh: () => void;
  onInspect: (ep: any) => void;
  onToggleIsolation: (ep: any) => void;
}

export const EndpointsView: React.FC<EndpointsViewProps> = ({
  endpoints,
  onRefresh,
  onInspect,
  onToggleIsolation,
}) => {
  const [searchTerm, setSearchTerm] = useState('');

  const filteredEndpoints = endpoints.filter(ep => {
    const term = searchTerm.toLowerCase();
    const host = (ep.hostname || '').toLowerCase();
    const ip = (ep.ip_address || '').toLowerCase();
    const os = (ep.os_name || '').toLowerCase();
    return host.includes(term) || ip.includes(term) || os.includes(term);
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
      <div className="page-header">
        <div>
          <h1 style={{ fontSize: '13px', fontWeight: 700, color: 'var(--color-text-primary)' }}>
            Monitored Host Endpoints Inventory
          </h1>
          <p style={{ fontSize: '12px', color: 'var(--color-text-secondary)', marginTop: '1px' }}>
            Real-time hardware telemetry, security agent health, and network containment controls
          </p>
        </div>

        <div style={{ display: 'flex', gap: '8px' }}>
          <button className="btn btn-secondary" onClick={onRefresh}>
            <Icons.Refresh size={14} /> Refresh Agents
          </button>
        </div>
      </div>

      {/* Search Bar */}
      <div className="card" style={{ padding: '8px 10px', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', maxWidth: '350px', width: '100%' }}>
          <input
            type="text"
            className="input"
            placeholder="Search by hostname, IP address, or OS..."
            value={searchTerm}
            onChange={e => setSearchTerm(e.target.value)}
          />
        </div>
        <span style={{ fontSize: '12px', color: 'var(--color-text-muted)' }}>
          Showing {filteredEndpoints.length} of {endpoints.length} endpoints
        </span>
      </div>

      {/* Endpoints Grid */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(260px, 1fr))', gap: '10px' }}>
        {filteredEndpoints.map(ep => (
          <div key={ep.id} className="card" style={{ padding: '10px 12px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
              <div>
                <div style={{ fontWeight: 700, fontSize: '13px', color: 'var(--color-text-primary)' }}>
                  {ep.hostname}
                </div>
                <div className="font-mono" style={{ fontSize: '12px', color: 'var(--color-primary)', marginTop: '1px' }}>
                  {ep.ip_address}
                </div>
              </div>
              <span className={`badge ${ep.status === 'ONLINE' ? 'badge-clean' : ep.status === 'ISOLATED' ? 'badge-critical' : 'badge-neutral'}`}>
                ● {ep.status}
              </span>
            </div>

            <div style={{ fontSize: '12px', color: 'var(--color-text-secondary)' }}>
              {ep.os_name} {ep.os_version} ({ep.os_architecture})
            </div>

            {/* Hardware Resource Dials */}
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '8px', textAlign: 'center' }}>
              <div style={{ backgroundColor: 'var(--color-surface-elevated)', padding: '8px', borderRadius: 'var(--radius-md)' }}>
                <div style={{ fontSize: '11px', color: 'var(--color-text-muted)' }}>CPU</div>
                <div className="font-mono" style={{ fontWeight: 700, fontSize: '14px', color: ep.cpu_percent > 80 ? 'var(--color-critical)' : 'var(--color-primary)' }}>
                  {ep.cpu_percent ? ep.cpu_percent.toFixed(1) : 0}%
                </div>
              </div>

              <div style={{ backgroundColor: 'var(--color-surface-elevated)', padding: '8px', borderRadius: 'var(--radius-md)' }}>
                <div style={{ fontSize: '11px', color: 'var(--color-text-muted)' }}>RAM</div>
                <div className="font-mono" style={{ fontWeight: 700, fontSize: '14px', color: ep.ram_percent > 80 ? 'var(--color-warning)' : 'var(--color-text-primary)' }}>
                  {ep.ram_percent ? ep.ram_percent.toFixed(1) : 0}%
                </div>
              </div>

              <div style={{ backgroundColor: 'var(--color-surface-elevated)', padding: '8px', borderRadius: 'var(--radius-md)' }}>
                <div style={{ fontSize: '11px', color: 'var(--color-text-muted)' }}>DISK</div>
                <div className="font-mono" style={{ fontWeight: 700, fontSize: '14px', color: 'var(--color-text-primary)' }}>
                  {ep.disk_percent ? ep.disk_percent.toFixed(1) : 0}%
                </div>
              </div>
            </div>

            {/* Security Posture Status */}
            <div style={{ display: 'flex', gap: '6px' }}>
              <span className={`badge ${ep.defender_enabled ? 'badge-clean' : 'badge-warning'}`} style={{ fontSize: '11px' }}>
                DEFENDER: {ep.defender_enabled ? 'ACTIVE' : 'INACTIVE'}
              </span>
              <span className={`badge ${ep.firewall_enabled ? 'badge-clean' : 'badge-warning'}`} style={{ fontSize: '11px' }}>
                FIREWALL: {ep.firewall_enabled ? 'ACTIVE' : 'INACTIVE'}
              </span>
            </div>

            {/* Action Buttons */}
            <div style={{ display: 'flex', gap: '8px', marginTop: '4px' }}>
              <button className="btn btn-secondary" style={{ flex: 1 }} onClick={() => onInspect(ep)}>
                Inspect Host
              </button>
              <button
                className={`btn ${ep.is_isolated ? 'btn-danger' : 'btn-secondary'}`}
                onClick={() => onToggleIsolation(ep)}
              >
                {ep.is_isolated ? <Icons.Unlock size={14} /> : <Icons.Lock size={14} />}
                {ep.is_isolated ? 'Unisolate' : 'Isolate'}
              </button>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
