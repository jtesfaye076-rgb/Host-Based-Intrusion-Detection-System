import React from 'react';
import type { NavPageId } from './Sidebar';

interface RightPanelProps {
  liveFeed: any[];
  anomalies: any[];
  incidents: any[];
  wsConnected: boolean;
  onNavigate: (page: NavPageId) => void;
}

const SEV_COLORS: Record<string, string> = {
  CRITICAL: 'var(--color-critical)',
  HIGH:     'var(--color-warning)',
  MEDIUM:   'var(--color-severity-medium)',
  LOW:      'var(--color-success)',
};
const SEV_BG: Record<string, string> = {
  CRITICAL: 'var(--color-critical-subtle)',
  HIGH:     'var(--color-warning-subtle)',
  MEDIUM:   'var(--color-severity-medium-subtle)',
  LOW:      'var(--color-success-subtle)',
};
const EVENT_COLORS: Record<string, string> = {
  anomaly_alert:    'var(--color-critical)',
  incident_alert:   'var(--color-critical)',
  fim_event:        'var(--color-warning)',
  windows_event:    'var(--color-info)',
  process_event:    'var(--color-accent-lavender)',
  active_response:  'var(--color-success)',
  telemetry_update: 'var(--color-info)',
};

function _timeAgo(ts: string): string {
  const diff = Math.floor((Date.now() - new Date(ts).getTime()) / 1000);
  if (diff < 5)   return 'just now';
  if (diff < 60)  return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff/60)}m ago`;
  return `${Math.floor(diff/3600)}h ago`;
}

export const RightPanel: React.FC<RightPanelProps> = ({
  liveFeed, anomalies, incidents, wsConnected, onNavigate,
}) => {
  const recentAlerts = [...incidents.filter(i=>i.status==='OPEN'), ...anomalies.filter(a=>a.status==='OPEN')]
    .slice(0, 6);

  return (
    <aside className="right-panel">
      <div className="right-panel-header">
        Live Activity
      </div>

      {/* WebSocket status */}
      <div className="right-panel-section">
        <div style={{ display:'flex', alignItems:'center', gap:'6px' }}>
          <span className={`pulse-indicator ${wsConnected ? 'green' : 'red'}`} />
          <span style={{ fontSize:'0.6875rem', fontWeight:600,
            color: wsConnected ? 'var(--color-success)' : 'var(--color-critical)' }}>
            {wsConnected ? 'Connected — Live stream active' : 'Disconnected — Reconnecting…'}
          </span>
        </div>
      </div>

      {/* Open alerts summary */}
      {recentAlerts.length > 0 && (
        <div className="right-panel-section">
          <div className="right-panel-section-title">Open Alerts</div>
          <div style={{ display:'flex', flexDirection:'column', gap:'4px' }}>
            {recentAlerts.map((item, i) => {
              const sev = item.severity || 'MEDIUM';
              return (
                <button
                  key={i}
                  onClick={() => onNavigate('alerts')}
                  style={{
                    display:'flex', alignItems:'flex-start', gap:'8px',
                    padding:'6px 8px',
                    borderRadius:'var(--radius-md)',
                    backgroundColor: SEV_BG[sev] || 'var(--color-surface-secondary)',
                    border:`1px solid ${SEV_COLORS[sev] || 'var(--color-border)'}22`,
                    cursor:'pointer', textAlign:'left', width:'100%',
                    transition:'opacity var(--transition-fast)',
                  }}
                >
                  <div style={{
                    width:6, height:6, borderRadius:'50%',
                    backgroundColor: SEV_COLORS[sev] || 'var(--color-info)',
                    marginTop:4, flexShrink:0,
                  }} />
                  <div style={{ minWidth:0, flex:1 }}>
                    <div style={{ fontSize:'0.6875rem', fontWeight:600, color:'var(--color-text-primary)',
                      overflow:'hidden', textOverflow:'ellipsis', whiteSpace:'nowrap' }}>
                      {item.title}
                    </div>
                    <div style={{ fontSize:'0.5625rem', color:'var(--color-text-muted)', marginTop:'1px' }}>
                      {sev} · {item.endpoint_id || 'LOCAL'}
                    </div>
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      )}

      {/* Live event feed */}
      <div className="right-panel-section" style={{ flex:1 }}>
        <div className="right-panel-section-title">Event Stream</div>

        {liveFeed.length === 0 ? (
          <div style={{ fontSize:'0.6875rem', color:'var(--color-text-muted)', textAlign:'center', padding:'16px 0' }}>
            {wsConnected ? 'Awaiting events…' : 'Offline'}
          </div>
        ) : (
          <div style={{ display:'flex', flexDirection:'column' }}>
            {liveFeed.slice(0, 14).map((item, i) => {
              const color = EVENT_COLORS[item.event] || 'var(--color-info)';
              let text = item.event?.replace(/_/g,' ').toUpperCase() || 'EVENT';
              if (item.event === 'anomaly_alert' && item.data?.rule_id)
                text = item.data.rule_id;
              if (item.event === 'fim_event' && item.data?.file_path)
                text = item.data.file_path.split('\\').pop() || text;
              if (item.event === 'windows_event' && item.data?.event_id)
                text = `Event ${item.data.event_id}`;

              return (
                <div key={i} className="activity-item">
                  <div className="activity-dot" style={{ backgroundColor:`${color}22`, color }}>
                    <span style={{ fontSize:'0.5rem', fontWeight:700 }}>
                      {item.event?.slice(0,2).toUpperCase()}
                    </span>
                  </div>
                  <div className="activity-content">
                    <div className="activity-title">{text}</div>
                    <div className="activity-meta">
                      {new Date().toLocaleTimeString('en-GB',{hour:'2-digit',minute:'2-digit',second:'2-digit'})}
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </aside>
  );
};
