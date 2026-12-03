import React, { useState } from 'react';
import { Icons } from '../common/Icons';

interface HostInspectorModalProps {
  endpoint: any;
  detail: any;
  processes: any[];
  onClose: () => void;
  onRefreshProcesses: (epId: string) => void;
  onKillProcess: (epId: string, pid: string) => void;
  onLockEndpoint: (epId: string) => void;
  onBeep: (epId: string) => void;
}

export const HostInspectorModal: React.FC<HostInspectorModalProps> = ({
  endpoint,
  detail,
  processes,
  onClose,
  onRefreshProcesses,
  onKillProcess,
  onLockEndpoint,
  onBeep,
}) => {
  const [tab, setTab] = useState<'info' | 'baselines' | 'processes'>('info');

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-dialog" style={{ maxWidth: '800px' }} onClick={e => e.stopPropagation()}>
        {/* Modal Header */}
        <div className="modal-header">
          <div>
            <h2 style={{ fontSize: '0.875rem', fontWeight: 800, color: 'var(--color-text-primary)' }}>
              {endpoint.hostname}
            </h2>
            <div className="font-mono" style={{ fontSize: '0.75rem', color: 'var(--color-primary)', marginTop: '2px' }}>
              UUID: {endpoint.id} • IP: {endpoint.ip_address}
            </div>
          </div>
          <button className="btn btn-ghost btn-icon" onClick={onClose}>
            <Icons.X size={18} />
          </button>
        </div>

        {/* Tab Switcher */}
        <div style={{ display: 'flex', borderBottom: '1px solid var(--color-border)', backgroundColor: 'var(--color-surface-elevated)', padding: '0 16px' }}>
          {[
            { id: 'info', label: 'Host Posture' },
            { id: 'baselines', label: 'Per-Endpoint Baselines' },
            { id: 'processes', label: 'Live Process Explorer' },
          ].map(t => (
            <button
              key={t.id}
              onClick={() => {
                setTab(t.id as any);
                if (t.id === 'processes') onRefreshProcesses(endpoint.id);
              }}
              style={{
                padding: '10px 14px',
                background: 'transparent',
                border: 'none',
                borderBottom: tab === t.id ? '2px solid var(--color-primary)' : '2px solid transparent',
                color: tab === t.id ? 'var(--color-primary)' : 'var(--color-text-secondary)',
                fontWeight: 600,
                fontSize: '0.8125rem',
                cursor: 'pointer',
              }}
            >
              {t.label}
            </button>
          ))}
        </div>

        {/* Modal Body */}
        <div className="modal-body">
          {/* Tab 1: Info */}
          {tab === 'info' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '8px' }}>
                <div className="card" style={{ padding: '7px 10px' }}>
                  <div style={{ fontSize: '0.6875rem', color: 'var(--color-text-muted)' }}>OPERATING SYSTEM</div>
                  <div style={{ fontWeight: 600, marginTop: '2px' }}>{endpoint.os_name} {endpoint.os_version}</div>
                </div>

                <div className="card" style={{ padding: '7px 10px' }}>
                  <div style={{ fontSize: '0.6875rem', color: 'var(--color-text-muted)' }}>ACTIVE CONSOLE USER</div>
                  <div style={{ fontWeight: 600, marginTop: '2px' }}>{endpoint.active_user || 'SYSTEM'}</div>
                </div>

                <div className="card" style={{ padding: '7px 10px' }}>
                  <div style={{ fontSize: '0.6875rem', color: 'var(--color-text-muted)' }}>CPU CORES & MEMORY</div>
                  <div style={{ fontWeight: 600, marginTop: '2px' }}>
                    {endpoint.cpu_cores} Cores • {endpoint.total_ram_bytes ? (endpoint.total_ram_bytes / 1024 ** 3).toFixed(1) : 0} GB RAM
                  </div>
                </div>

                <div className="card" style={{ padding: '7px 10px' }}>
                  <div style={{ fontSize: '0.6875rem', color: 'var(--color-text-muted)' }}>SYSTEM UPTIME</div>
                  <div style={{ fontWeight: 600, marginTop: '2px' }}>
                    {Math.floor((endpoint.uptime_seconds || 0) / 3600)} Hours
                  </div>
                </div>
              </div>

              <div style={{ display: 'flex', gap: '10px', marginTop: '6px' }}>
                <button className="btn btn-danger" onClick={() => onLockEndpoint(endpoint.id)}>
                  <Icons.Lock size={14} /> Lock Workstation Now
                </button>
                <button className="btn btn-secondary" onClick={() => onBeep(endpoint.id)}>
                  Sound Audible Warning
                </button>
              </div>
            </div>
          )}

          {/* Tab 2: Baselines */}
          {tab === 'baselines' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              <p style={{ fontSize: '0.8125rem', color: 'var(--color-text-secondary)' }}>
                Isolated Gaussian distribution baselines calculated strictly for <strong>{endpoint.hostname}</strong>:
              </p>
              {(detail?.baselines || []).map((b: any, idx: number) => (
                <div
                  key={idx}
                  className="card"
                  style={{
                    padding: '8px 10px',
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                  }}
                >
                  <div>
                    <div className="font-mono" style={{ fontWeight: 700, color: 'var(--color-primary)' }}>
                      {b.metric_name}
                    </div>
                    <div style={{ fontSize: '0.6875rem', color: 'var(--color-text-muted)', marginTop: '2px' }}>
                      N={b.sample_count} Samples • Dynamic Rolling Window
                    </div>
                  </div>
                  <div style={{ textAlign: 'right', fontSize: '0.8125rem' }}>
                    <div>Mean (μ): <strong className="font-mono">{b.mean?.toFixed(2)}</strong></div>
                    <div>StdDev (σ): <strong className="font-mono">{b.std_dev?.toFixed(2)}</strong></div>
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Tab 3: Processes */}
          {tab === 'processes' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span style={{ fontSize: '0.8125rem', color: 'var(--color-text-secondary)' }}>
                  Active running processes on host:
                </span>
                <button className="btn btn-secondary btn-sm" onClick={() => onRefreshProcesses(endpoint.id)}>
                  <Icons.Refresh size={12} /> Refresh
                </button>
              </div>

              <div style={{ maxHeight: '340px', overflowY: 'auto' }} className="table-container">
                <table className="table">
                  <thead>
                    <tr>
                      <th>PID</th>
                      <th>Process Name</th>
                      <th>Containment</th>
                    </tr>
                  </thead>
                  <tbody>
                    {processes.map((p, idx) => (
                      <tr key={idx}>
                        <td className="font-mono" style={{ fontSize: '0.75rem' }}>{p.pid}</td>
                        <td style={{ fontWeight: 600 }}>{p.name}</td>
                        <td>
                          <button
                            className="btn btn-danger-outline btn-sm"
                            onClick={() => onKillProcess(endpoint.id, String(p.pid))}
                          >
                            Kill Process
                          </button>
                        </td>
                      </tr>
                    ))}
                    {processes.length === 0 && (
                      <tr>
                        <td colSpan={3} style={{ padding: '8px 10px', textAlign: 'center', color: 'var(--color-text-muted)' }}>
                          Click Refresh to fetch active process tree.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
