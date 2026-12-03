import React from 'react';
import { Icons } from '../components/common/Icons';

interface ResponseViewProps {
  actions: any[];
  endpoints: any[];
  actingRole: 'admin' | 'analyst';
  isDryRun: boolean;
  onRoleChange: (role: 'admin' | 'analyst') => void;
  onDryRunToggle: () => void;
  onHandleDecision: (actionId: number, decision: 'APPROVED' | 'CANCELLED') => void;
  onDispatchCommand: (endpointId: string, cmdType: string, params?: any) => void;
  onRefresh: () => void;
}

export const ResponseView: React.FC<ResponseViewProps> = ({
  actions,
  endpoints,
  actingRole,
  isDryRun,
  onRoleChange,
  onDryRunToggle,
  onHandleDecision,
  onDispatchCommand,
  onRefresh,
}) => {
  const pendingActions = actions.filter(a => a.status === 'AWAITING_DECISION');

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
      <div className="page-header">
        <div>
          <h1 style={{ fontSize: '13px', fontWeight: 700, color: 'var(--color-text-primary)' }}>
            Active Incident Response & Containment Center
          </h1>
          <p style={{ fontSize: '12px', color: 'var(--color-text-secondary)', marginTop: '1px' }}>
            Two-Person Rule containment authorization, Role-Based Access Control, and Dry-Run simulations
          </p>
        </div>

        <button className="btn btn-secondary" onClick={onRefresh}>
          <Icons.Refresh size={14} /> Refresh Queue
        </button>
      </div>

      {/* RBAC Role & Dry-Run Simulation Controls Bar */}
      <div className="card" style={{ padding: '8px 12px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          <span style={{ fontSize: '13px', fontWeight: 600, color: 'var(--color-text-secondary)' }}>
            SOC Operator Role:
          </span>
          <div style={{ display: 'flex', gap: '6px' }}>
            <button
              className={`btn btn-sm ${actingRole === 'admin' ? 'btn-primary' : 'btn-secondary'}`}
              onClick={() => onRoleChange('admin')}
            >
              Admin (Full Authorization)
            </button>
            <button
              className={`btn btn-sm ${actingRole === 'analyst' ? 'btn-primary' : 'btn-secondary'}`}
              onClick={() => onRoleChange('analyst')}
            >
              Analyst (Restricted / Read-Only)
            </button>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <span style={{ fontSize: '13px', color: isDryRun ? 'var(--color-warning)' : 'var(--color-text-secondary)' }}>
            Simulation Mode:
          </span>
          <button
            className={`btn btn-sm ${isDryRun ? 'btn-primary' : 'btn-secondary'}`}
            onClick={onDryRunToggle}
          >
            {isDryRun ? 'DRY-RUN SIMULATION ON' : 'DRY-RUN OFF (LIVE REMEDIATION)'}
          </button>
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1.3fr 1fr', gap: '10px' }}>
        {/* Two-Person Approval Queue */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
          <div>
            <h2 style={{ fontSize: '13px', fontWeight: 700, color: 'var(--color-text-primary)' }}>
              Two-Person Rule Approval Queue ({pendingActions.length})
            </h2>
            <p style={{ fontSize: '12px', color: 'var(--color-text-secondary)' }}>
              Automated containment policies awaiting SOC operator confirmation
            </p>
          </div>

          {pendingActions.map(act => (
            <div key={act.id} className="card" style={{ padding: '10px 12px', borderLeft: '4px solid var(--color-critical)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                <span className="badge badge-critical">{act.action_type}</span>
                <span className="font-mono" style={{ fontSize: '12px', color: 'var(--color-text-muted)' }}>
                  Target: {act.endpoint_id}
                </span>
              </div>

              <div style={{ marginTop: '4px', fontSize: '13px', color: 'var(--color-text-primary)' }}>
                <strong>Payload: </strong>
                <code style={{ fontSize: '12px' }}>{JSON.stringify(act.action_payload)}</code>
              </div>

              <div style={{ display: 'flex', gap: '8px', marginTop: '8px' }}>
                <button className="btn btn-primary btn-sm" onClick={() => onHandleDecision(act.id, 'APPROVED')}>
                  <Icons.Check size={12} /> Approve & Execute
                </button>
                <button className="btn btn-danger-outline btn-sm" onClick={() => onHandleDecision(act.id, 'CANCELLED')}>
                  <Icons.X size={12} /> Dismiss Action
                </button>
              </div>
            </div>
          ))}

          {pendingActions.length === 0 && (
            <div className="card" style={{ padding: '10px 12px', textAlign: 'center', color: 'var(--color-text-muted)' }}>
              No containment actions awaiting decision. All policies clear.
            </div>
          )}
        </div>

        {/* Direct Remote Remediation Panel */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
          <div>
            <h2 style={{ fontSize: '13px', fontWeight: 700, color: 'var(--color-text-primary)' }}>
              Direct Remediation Dispatcher
            </h2>
            <p style={{ fontSize: '12px', color: 'var(--color-text-secondary)' }}>
              Dispatch live commands directly to active host endpoints
            </p>
          </div>

          <div className="card" style={{ padding: '10px 12px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
            <div>
              <label style={{ fontSize: '12px', fontWeight: 600, color: 'var(--color-text-secondary)', display: 'block', marginBottom: '4px' }}>
                Select Target Endpoint:
              </label>
              <select id="targetEndpointSelect" className="select">
                {endpoints.map(ep => (
                  <option key={ep.id} value={ep.id}>
                    {ep.hostname} ({ep.id}) - {ep.status}
                  </option>
                ))}
              </select>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px' }}>
              <button
                className="btn btn-secondary"
                onClick={() => {
                  const sel = (document.getElementById('targetEndpointSelect') as HTMLSelectElement).value;
                  if (sel) onDispatchCommand(sel, 'LOCK_ENDPOINT');
                }}
              >
                <Icons.Lock size={14} /> Lock Workstation
              </button>

              <button
                className="btn btn-secondary"
                onClick={() => {
                  const sel = (document.getElementById('targetEndpointSelect') as HTMLSelectElement).value;
                  if (sel) onDispatchCommand(sel, 'AUDIBLE_BEEP', { frequency_hz: '1200', duration_ms: '1500' });
                }}
              >
                Audible Beep
              </button>

              <button
                className="btn btn-secondary"
                onClick={() => {
                  const sel = (document.getElementById('targetEndpointSelect') as HTMLSelectElement).value;
                  const msg = prompt('Enter popup message for user:');
                  if (sel && msg) onDispatchCommand(sel, 'POPUP_MESSAGE', { title: 'SOC ALERT', message: msg });
                }}
              >
                Desktop Popup
              </button>

              <button
                className="btn btn-secondary"
                onClick={() => {
                  const sel = (document.getElementById('targetEndpointSelect') as HTMLSelectElement).value;
                  const pid = prompt('Enter Process PID to terminate:');
                  if (sel && pid) onDispatchCommand(sel, 'KILL_PROCESS', { pid });
                }}
              >
                Kill Process PID
              </button>

              <button
                className="btn btn-danger"
                onClick={() => {
                  const sel = (document.getElementById('targetEndpointSelect') as HTMLSelectElement).value;
                  if (sel && confirm('Are you sure you want to isolate this host from the network?')) {
                    onDispatchCommand(sel, 'ISOLATE_ENDPOINT');
                  }
                }}
              >
                Isolate Host
              </button>

              <button
                className="btn btn-secondary"
                onClick={() => {
                  const sel = (document.getElementById('targetEndpointSelect') as HTMLSelectElement).value;
                  if (sel) onDispatchCommand(sel, 'UNISOLATE_ENDPOINT');
                }}
              >
                Unisolate Host
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
