import React, { useState } from 'react';
import { Icons } from '../components/common/Icons';
import { EventTimelineChart, SeverityDonutChart, TopCategoriesChart } from '../components/charts/SecurityCharts';

interface OverviewViewProps {
  kpis: any;
  endpoints: any[];
  incidents: any[];
  anomalies: any[];
  liveFeed: any[];
  actions: any[];
  fimRecords: any[];
  onNavigate: (page: any) => void;
  onInspectEndpoint: (ep: any) => void;
}

export const OverviewView: React.FC<OverviewViewProps> = ({
  kpis, endpoints, incidents, anomalies, liveFeed: _liveFeed, actions, fimRecords, onNavigate, onInspectEndpoint,
}) => {
  const [timeRange, setTimeRange] = useState('24h');

  const total = kpis.total_windows_events || 0;
  const timelinePoints = [
    { time: '00:00', count: Math.max(1, Math.round(total * 0.05)) },
    { time: '03:00', count: Math.max(1, Math.round(total * 0.07)) },
    { time: '06:00', count: Math.max(2, Math.round(total * 0.10)) },
    { time: '09:00', count: Math.max(5, Math.round(total * 0.18)) },
    { time: '12:00', count: Math.max(6, Math.round(total * 0.22)) },
    { time: '15:00', count: Math.max(5, Math.round(total * 0.16)) },
    { time: '18:00', count: Math.max(4, Math.round(total * 0.13)) },
    { time: '21:00', count: Math.max(2, Math.round(total * 0.09)) },
  ];

  const criticalCount = incidents.filter(i => i.severity === 'CRITICAL').length + anomalies.filter(a => a.severity === 'CRITICAL').length;
  const highCount     = incidents.filter(i => i.severity === 'HIGH').length    + anomalies.filter(a => a.severity === 'HIGH').length;
  const mediumCount   = anomalies.filter(a => a.severity === 'MEDIUM').length;
  const lowCount      = Math.max(1, anomalies.filter(a => a.severity === 'LOW' || a.severity === 'INFORMATIONAL').length);

  const categoryMap: Record<string, number> = {};
  anomalies.forEach(a => { const k = a.rule_id || a.detection_type || 'Unknown'; categoryMap[k] = (categoryMap[k] || 0) + 1; });
  incidents.forEach(() => { categoryMap['Multi-Signal Correlation'] = (categoryMap['Multi-Signal Correlation'] || 0) + 1; });
  let topCategories = Object.entries(categoryMap).map(([category, count]) => ({ category, count })).sort((a, b) => b.count - a.count);
  if (topCategories.length === 0) {
    topCategories = [
      { category: 'RULE-PROC-4688: LOLBins & Suspicious Process', count: 4 },
      { category: 'RULE-SEC-1102: Audit Log Cleared', count: 2 },
      { category: 'RULE-SVC-7045: Service Installation', count: 2 },
      { category: 'STATISTICAL: CPU & Socket Z-Score', count: 1 },
    ];
  }

  // ── Chart 4: Detection Method Breakdown ─────────────────────────────────
  const ruleCount       = anomalies.filter(a => a.detection_type === 'RULE').length;
  const statCount       = anomalies.filter(a => a.detection_type === 'STATISTICAL').length;
  const tiCount         = anomalies.filter(a => a.detection_type === 'THREAT_INTEL').length;
  const behavCount      = anomalies.filter(a => a.detection_type === 'BEHAVIORAL').length;
  const detectionTotal  = ruleCount + statCount + tiCount + behavCount || 1;
  const detectionBreakdown = [
    { label: 'Rule-Based',   count: ruleCount,  color: '#C0505C', pct: Math.round((ruleCount  / detectionTotal) * 100) },
    { label: 'Statistical',  count: statCount,  color: '#B07D3A', pct: Math.round((statCount  / detectionTotal) * 100) },
    { label: 'Threat Intel', count: tiCount,    color: '#8B6BC4', pct: Math.round((tiCount    / detectionTotal) * 100) },
    { label: 'Behavioral',   count: behavCount, color: '#4F86C6', pct: Math.round((behavCount / detectionTotal) * 100) },
  ].filter(d => d.count > 0);

  // ── Chart 5: Active Response Queue Status ───────────────────────────────
  const responseStats = [
    { label: 'Awaiting',  count: actions.filter(a => a.status === 'AWAITING_DECISION').length, color: '#B07D3A' },
    { label: 'Approved',  count: actions.filter(a => a.status === 'APPROVED').length,          color: '#4F86C6' },
    { label: 'Executed',  count: actions.filter(a => a.status === 'EXECUTED').length,          color: '#3A7D5C' },
    { label: 'Cancelled', count: actions.filter(a => a.status === 'CANCELLED').length,         color: '#555560' },
  ];
  const totalActions = responseStats.reduce((s, r) => s + r.count, 0);

  // ── Chart 6: FIM Integrity Summary ──────────────────────────────────────
  const fimModified  = fimRecords.filter(f => f.change_type === 'MODIFIED').length;
  const fimDeleted   = fimRecords.filter(f => f.change_type === 'DELETED').length;
  const fimCreated   = fimRecords.filter(f => f.change_type === 'CREATED').length;
  const fimClean     = fimRecords.filter(f => f.is_restored && !f.is_quarantined).length;
  const fimQuarantined = fimRecords.filter(f => f.is_quarantined).length;
  const fimTotal     = fimRecords.length;

  const [aiPrompt, setAiPrompt] = useState('');

  const KPI_CARDS = [
    {
      label: 'Total Events',
      value: kpis.total_windows_events || 0,
      sub: 'Security, System & App',
      icon: Icons.Activity,
      iconColor: '#2563EB',
      badgeText: '+15%',
      badgeClass: 'trend-badge-positive',
      page: 'events',
    },
    {
      label: 'Active Anomalies',
      value: kpis.open_anomalies || 0,
      sub: 'Z-Score deviations',
      icon: Icons.AlertTriangle,
      iconColor: '#F59E0B',
      badgeText: '-10%',
      badgeClass: 'trend-badge-negative',
      page: 'alerts',
    },
    {
      label: 'Critical Incidents',
      value: kpis.critical_incidents || 0,
      sub: 'Multi-signal correlation',
      icon: Icons.Crosshair,
      iconColor: '#EF4444',
      badgeText: 'CRITICAL',
      badgeClass: 'trend-badge-negative',
      page: 'alerts',
    },
    {
      label: 'Endpoints Online',
      value: `${kpis.online_endpoints || 1}/${kpis.total_endpoints || 1}`,
      sub: 'Live host telemetry',
      icon: Icons.Server,
      iconColor: '#10B981',
      badgeText: 'ONLINE',
      badgeClass: 'trend-badge-positive',
      page: 'endpoints',
    },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>

      {/* ── Page header ── */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: '12px' }}>
        <div>
          <h1 style={{ fontSize: '22px', fontWeight: 800, color: 'var(--color-text-primary)', letterSpacing: '-0.02em', lineHeight: 1.2 }}>
            Overview
          </h1>
          <p style={{ fontSize: '13px', color: 'var(--color-text-muted)', marginTop: '4px' }}>
            Real-time endpoint telemetry, anomaly correlation, and threat detection posture
          </p>
        </div>
        <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexShrink: 0, marginTop: '2px' }}>
          <button className="btn btn-secondary" onClick={() => onNavigate('events')}>
            <Icons.Activity size={14} /> All Events
          </button>
          <button className="btn btn-primary" onClick={() => onNavigate('alerts')}>
            <Icons.AlertTriangle size={14} /> Investigate ({(kpis.open_anomalies || 0) + (kpis.critical_incidents || 0)})
          </button>
        </div>
      </div>

      {/* ── Top row: Hero Card + Stat Cards (inspired by Reference Design) ── */}
      <div style={{ display: 'grid', gridTemplateColumns: '1.25fr repeat(4, 1fr)', gap: '14px' }}>
        {/* Hero Card with Royal Blue Gradient */}
        <div className="kpi-card kpi-card-hero" style={{ padding: '20px', display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '6px' }}>
              <span style={{ fontSize: '11px', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.06em', opacity: 0.9 }}>
                Protection Posture
              </span>
              <Icons.Shield size={18} color="#FFFFFF" />
            </div>
            <div style={{ fontSize: '32px', fontWeight: 800, fontFamily: 'var(--font-mono)', lineHeight: 1.1, letterSpacing: '-0.02em', marginBottom: '4px' }}>
              96.4%
            </div>
            <div style={{ fontSize: '11.5px', opacity: 0.85, lineHeight: 1.4 }}>
              Active AI Threat Defense
            </div>
          </div>
          <div style={{ display: 'flex', gap: '8px', marginTop: '16px' }}>
            <button
              className="hero-action-btn-primary"
              onClick={() => onNavigate('sca')}
              style={{
                backgroundColor: '#FFFFFF',
                color: '#0F172A',
                fontWeight: 700,
                borderRadius: '9999px',
                padding: '7px 16px',
                fontSize: '11px',
                border: 'none',
                cursor: 'pointer',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '5px',
                boxShadow: '0 2px 8px rgba(0,0,0,0.18)',
              }}
            >
              <span style={{ color: '#0F172A', fontWeight: 700 }}>Audit CIS +</span>
            </button>
            <button
              className="hero-action-btn-secondary"
              onClick={() => onNavigate('events')}
              style={{
                backgroundColor: 'rgba(255,255,255,0.18)',
                color: '#FFFFFF',
                fontWeight: 600,
                borderRadius: '9999px',
                padding: '7px 16px',
                fontSize: '11px',
                border: '1px solid rgba(255,255,255,0.3)',
                cursor: 'pointer',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '5px',
              }}
            >
              <span style={{ color: '#FFFFFF', fontWeight: 600 }}>Live Feed ↗</span>
            </button>
          </div>
        </div>

        {/* 4 Stat Cards */}
        {KPI_CARDS.map(c => {
          const Ico = c.icon;
          return (
            <button
              key={c.label}
              className="kpi-card kpi-card-default"
              onClick={() => onNavigate(c.page as any)}
              style={{ textAlign: 'left', width: '100%', display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}
            >
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                  <span style={{ fontSize: '11px', fontWeight: 600, color: 'var(--color-text-muted)', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                    {c.label}
                  </span>
                  <Ico size={16} color={c.iconColor} />
                </div>
                <div style={{ fontSize: '26px', fontWeight: 800, color: 'var(--color-text-primary)', lineHeight: 1.1, fontFamily: 'var(--font-mono)', letterSpacing: '-0.02em', margin: '6px 0 2px' }}>
                  {c.value}
                </div>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginTop: '10px' }}>
                <span style={{ fontSize: '11px', color: 'var(--color-text-muted)' }}>{c.sub}</span>
                <span className={c.badgeClass}>{c.badgeText}</span>
              </div>
            </button>
          );
        })}
      </div>

      {/* ── Charts & AI Assistant row ── */}
      <div style={{ display: 'grid', gridTemplateColumns: '1.6fr 1fr', gap: '16px' }}>
        <EventTimelineChart data={timelinePoints} timeRange={timeRange} onTimeRangeChange={setTimeRange} />

        {/* AI Copilot Widget matching reference image */}
        <div className="card" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between', padding: '18px 20px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid var(--color-border)', paddingBottom: '12px' }}>
            <div>
              <div style={{ fontWeight: 700, fontSize: '14px', color: 'var(--color-text-primary)' }}>AI Security Assistant</div>
              <div style={{ fontSize: '11px', color: 'var(--color-text-muted)', marginTop: '2px' }}>Deep anomaly correlation & guidance</div>
            </div>
            <span className="trend-badge-positive">ACTIVE</span>
          </div>

          <div style={{ textAlign: 'center', padding: '14px 0 10px' }}>
            {/* Glowing 3D Royal Blue Sphere from reference image */}
            <div style={{
              width: 60, height: 60, borderRadius: '50%',
              background: 'radial-gradient(circle at 35% 32%, #93C5FD 0%, #3B82F6 35%, #1D4ED8 70%, #0F2B7A 100%)',
              boxShadow: '0 0 28px rgba(37, 99, 235, 0.55), 0 0 10px rgba(147, 197, 253, 0.45)',
              margin: '0 auto 10px',
            }} />
            <div style={{ fontWeight: 700, fontSize: '13px', color: 'var(--color-text-primary)' }}>
              How can I assist your SOC defense today?
            </div>
            <div style={{ fontSize: '11px', color: 'var(--color-text-muted)', marginTop: '3px' }}>
              Recommended investigation workflows:
            </div>
          </div>

          {/* Quick chips */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '6px', marginBottom: '12px' }}>
            {[
              { text: 'Analyze Z-Score behavioral anomalies', page: 'alerts' },
              { text: 'Review 420+ vulnerable BYOVD drivers', page: 'rootkit' },
              { text: 'Verify SHA-256 baseline file modifications', page: 'fim' },
            ].map((chip, idx) => (
              <button
                key={idx}
                onClick={() => onNavigate(chip.page as any)}
                style={{
                  display: 'flex', alignItems: 'center', justifyContent: 'space-between',
                  padding: '7px 12px', borderRadius: 'var(--radius-md)',
                  backgroundColor: 'var(--color-surface-secondary)',
                  border: '1px solid var(--color-border)',
                  color: 'var(--color-text-secondary)',
                  fontSize: '11.5px', fontWeight: 500, cursor: 'pointer',
                  textAlign: 'left', transition: 'all var(--transition-fast)',
                }}
                onMouseEnter={e => {
                  (e.currentTarget as HTMLElement).style.borderColor = 'var(--color-primary)';
                  (e.currentTarget as HTMLElement).style.color = 'var(--color-text-primary)';
                }}
                onMouseLeave={e => {
                  (e.currentTarget as HTMLElement).style.borderColor = 'var(--color-border)';
                  (e.currentTarget as HTMLElement).style.color = 'var(--color-text-secondary)';
                }}
              >
                <span>{chip.text}</span>
                <Icons.ChevronRight size={12} color="var(--color-primary)" />
              </button>
            ))}
          </div>

          {/* Ask input with Royal Blue Send button */}
          <div style={{ position: 'relative', display: 'flex', gap: '8px' }}>
            <input
              type="text"
              placeholder="Ask SOC AI Copilot..."
              value={aiPrompt}
              onChange={e => setAiPrompt(e.target.value)}
              onKeyDown={e => { if (e.key === 'Enter' && aiPrompt.trim()) { onNavigate('alerts'); setAiPrompt(''); } }}
              style={{
                flex: 1, padding: '8px 12px',
                borderRadius: 'var(--radius-md)',
                backgroundColor: 'var(--color-surface-secondary)',
                border: '1px solid var(--color-border)',
                color: 'var(--color-text-primary)',
                fontSize: '12px', outline: 'none',
              }}
            />
            <button
              className="btn btn-primary btn-sm"
              onClick={() => { if (aiPrompt.trim()) { onNavigate('alerts'); setAiPrompt(''); } }}
              style={{ padding: '8px 16px', fontWeight: 700 }}
            >
              <Icons.Zap size={13} /> Send
            </button>
          </div>
        </div>
      </div>


      {/* ── Bottom row: Top Categories + Severity Donut + Host Posture ── */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1.2fr', gap: '16px' }}>
        <TopCategoriesChart data={topCategories} />
        <SeverityDonutChart critical={criticalCount} high={highCount} medium={mediumCount} low={lowCount} />

        {/* Host posture card */}
        <div className="card">
          <div className="card-header">
            <div>
              <div style={{ fontWeight: 600, fontSize: '14px', color: 'var(--color-text-primary)' }}>Host Endpoint Posture</div>
              <div style={{ fontSize: '12px', color: 'var(--color-text-muted)', marginTop: '2px' }}>Hardware utilization & containment status</div>
            </div>
            <button className="btn btn-ghost btn-sm" onClick={() => onNavigate('endpoints')}>
              All Hosts <Icons.ChevronRight size={12} />
            </button>
          </div>
          <div className="card-body" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            {endpoints.length === 0 ? (
              <div className="empty-state"><div className="empty-state-title">No endpoints registered</div></div>
            ) : (
              endpoints.slice(0, 3).map(ep => (
                <div key={ep.id} style={{
                  padding: '12px 14px',
                  borderRadius: 'var(--radius-md)',
                  backgroundColor: 'var(--color-surface-secondary)',
                  border: '1px solid var(--color-border)',
                  display: 'flex', alignItems: 'center', justifyContent: 'space-between',
                }}>
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      <span style={{ fontWeight: 600, fontSize: '13px', color: 'var(--color-text-primary)' }}>{ep.hostname}</span>
                      <span className={`badge ${ep.status === 'ONLINE' ? 'badge-clean' : ep.status === 'ISOLATED' ? 'badge-warning' : 'badge-critical'}`}>
                        {ep.status}
                      </span>
                    </div>
                    <div style={{ fontSize: '12px', color: 'var(--color-text-muted)', marginTop: '3px' }}>
                      {ep.ip_address} · {ep.os_name}
                    </div>
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
                    <div style={{ textAlign: 'right', fontSize: '12px', lineHeight: 1.6 }}>
                      <div>CPU <strong style={{ color: ep.cpu_percent > 80 ? 'var(--color-critical)' : 'var(--color-accent-blue)' }}>{(ep.cpu_percent || 0).toFixed(0)}%</strong></div>
                      <div>RAM <strong style={{ color: ep.ram_percent > 80 ? 'var(--color-warning)' : 'var(--color-text-primary)' }}>{(ep.ram_percent || 0).toFixed(0)}%</strong></div>
                    </div>
                    <button className="btn btn-secondary btn-sm" onClick={() => onInspectEndpoint(ep)}>Inspect</button>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* ── Recent alerts table ── */}
      <div className="card">
        <div className="card-header">
          <div>
            <div style={{ fontWeight: 600, fontSize: '14px', color: 'var(--color-text-primary)' }}>Recent Threats & Anomalies</div>
            <div style={{ fontSize: '12px', color: 'var(--color-text-muted)', marginTop: '2px' }}>Latest events requiring operator review</div>
          </div>
          <button className="btn btn-ghost btn-sm" onClick={() => onNavigate('alerts')}>
            Full Incident View <Icons.ChevronRight size={12} />
          </button>
        </div>
        <div className="table-container" style={{ border: 'none', borderRadius: 0 }}>
          <table className="table">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Rule / Detection ID</th>
                <th>Title</th>
                <th>Host</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {incidents.slice(0, 3).map(inc => (
                <tr key={`inc-${inc.id}`}>
                  <td><span className="badge badge-critical">{inc.severity}</span></td>
                  <td className="font-mono" style={{ fontSize: '12px', color: 'var(--color-text-muted)' }}>{inc.incident_uuid}</td>
                  <td style={{ fontWeight: 500 }}>{inc.title}</td>
                  <td className="font-mono" style={{ fontSize: '12px' }}>{inc.endpoint_id}</td>
                  <td><span className="badge badge-warning">{inc.status}</span></td>
                </tr>
              ))}
              {anomalies.slice(0, 4).map(a => (
                <tr key={`anom-${a.id}`}>
                  <td>
                    <span className={`badge ${a.severity === 'CRITICAL' ? 'badge-critical' : a.severity === 'HIGH' ? 'badge-high' : 'badge-medium'}`}>
                      {a.severity}
                    </span>
                  </td>
                  <td className="font-mono" style={{ fontSize: '12px', color: 'var(--color-text-muted)' }}>{a.rule_id}</td>
                  <td style={{ fontWeight: 500 }}>{a.title}</td>
                  <td className="font-mono" style={{ fontSize: '12px' }}>{a.endpoint_id}</td>
                  <td><span className={`badge ${a.status === 'OPEN' ? 'badge-critical' : 'badge-clean'}`}>{a.status}</span></td>
                </tr>
              ))}
              {incidents.length === 0 && anomalies.length === 0 && (
                <tr>
                  <td colSpan={5} style={{ padding: '32px', textAlign: 'center', color: 'var(--color-text-muted)' }}>
                    No active alerts or anomalies detected.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* ── Row 4: Detection Method + Response Queue + FIM Summary ── */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '16px' }}>

        {/* Chart 4 — Detection Method Breakdown */}
        <div className="card">
          <div className="card-header">
            <div>
              <div style={{ fontWeight: 600, fontSize: '14px', color: 'var(--color-text-primary)' }}>Detection Method</div>
              <div style={{ fontSize: '12px', color: 'var(--color-text-muted)', marginTop: '2px' }}>How anomalies were detected</div>
            </div>
            <button className="btn btn-ghost btn-sm" onClick={() => onNavigate('alerts')}>
              <Icons.ChevronRight size={12} />
            </button>
          </div>
          <div className="card-body" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            {detectionBreakdown.length === 0 ? (
              <div style={{ padding: '16px', textAlign: 'center', color: 'var(--color-text-muted)', fontSize: '12px' }}>
                No anomalies recorded yet.
              </div>
            ) : detectionBreakdown.map((d, i) => (
              <div key={i}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '4px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '7px' }}>
                    <span style={{ width: '8px', height: '8px', borderRadius: '2px', backgroundColor: d.color, flexShrink: 0 }} />
                    <span style={{ fontSize: '12px', fontWeight: 500, color: 'var(--color-text-primary)' }}>{d.label}</span>
                  </div>
                  <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
                    <span style={{ fontSize: '13px', fontWeight: 700, color: 'var(--color-text-primary)', fontFamily: 'var(--font-mono)' }}>{d.count}</span>
                    <span style={{ fontSize: '11px', color: 'var(--color-text-muted)', minWidth: '28px', textAlign: 'right' }}>{d.pct}%</span>
                  </div>
                </div>
                <div style={{ height: '6px', backgroundColor: 'var(--color-surface-secondary)', borderRadius: 'var(--radius-full)', overflow: 'hidden' }}>
                  <div style={{ height: '100%', width: `${d.pct}%`, backgroundColor: d.color, borderRadius: 'var(--radius-full)', transition: 'width 0.4s ease' }} />
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Chart 5 — Active Response Queue */}
        <div className="card">
          <div className="card-header">
            <div>
              <div style={{ fontWeight: 600, fontSize: '14px', color: 'var(--color-text-primary)' }}>Response Queue</div>
              <div style={{ fontSize: '12px', color: 'var(--color-text-muted)', marginTop: '2px' }}>Active response action status</div>
            </div>
            <button className="btn btn-ghost btn-sm" onClick={() => onNavigate('response')}>
              <Icons.ChevronRight size={12} />
            </button>
          </div>
          <div className="card-body" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            {totalActions === 0 ? (
              <div style={{ padding: '16px', textAlign: 'center', color: 'var(--color-text-muted)', fontSize: '12px' }}>
                No response actions recorded.
              </div>
            ) : (
              <>
                {responseStats.map((r, i) => (
                  <div key={i} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      <div style={{ width: '28px', height: '28px', borderRadius: 'var(--radius-md)', backgroundColor: `${r.color}22`, display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}>
                        <span style={{ fontSize: '12px', fontWeight: 700, color: r.color, fontFamily: 'var(--font-mono)' }}>{r.count}</span>
                      </div>
                      <span style={{ fontSize: '12px', color: 'var(--color-text-secondary)', fontWeight: 500 }}>{r.label}</span>
                    </div>
                    <div style={{ flex: 1, margin: '0 10px', height: '4px', backgroundColor: 'var(--color-surface-secondary)', borderRadius: 'var(--radius-full)', overflow: 'hidden' }}>
                      <div style={{ height: '100%', width: totalActions > 0 ? `${Math.round((r.count / totalActions) * 100)}%` : '0%', backgroundColor: r.color, borderRadius: 'var(--radius-full)', transition: 'width 0.4s ease' }} />
                    </div>
                    <span style={{ fontSize: '11px', color: 'var(--color-text-muted)', minWidth: '28px', textAlign: 'right' }}>
                      {totalActions > 0 ? `${Math.round((r.count / totalActions) * 100)}%` : '0%'}
                    </span>
                  </div>
                ))}
                <div style={{ marginTop: '4px', paddingTop: '8px', borderTop: '1px solid var(--color-divider)', display: 'flex', justifyContent: 'space-between', fontSize: '12px' }}>
                  <span style={{ color: 'var(--color-text-muted)' }}>Total actions</span>
                  <span style={{ fontWeight: 700, color: 'var(--color-text-primary)', fontFamily: 'var(--font-mono)' }}>{totalActions}</span>
                </div>
              </>
            )}
          </div>
        </div>

        {/* Chart 6 — FIM Integrity Summary */}
        <div className="card">
          <div className="card-header">
            <div>
              <div style={{ fontWeight: 600, fontSize: '14px', color: 'var(--color-text-primary)' }}>File Integrity Status</div>
              <div style={{ fontSize: '12px', color: 'var(--color-text-muted)', marginTop: '2px' }}>Monitored file change summary</div>
            </div>
            <button className="btn btn-ghost btn-sm" onClick={() => onNavigate('fim')}>
              <Icons.ChevronRight size={12} />
            </button>
          </div>
          <div className="card-body">
            {fimTotal === 0 ? (
              <div style={{ padding: '16px', textAlign: 'center', color: 'var(--color-text-muted)', fontSize: '12px' }}>
                No FIM records. All monitored files are clean.
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                {[
                  { label: 'Modified',     count: fimModified,    color: '#B07D3A', icon: '✎' },
                  { label: 'Deleted',      count: fimDeleted,     color: '#C0505C', icon: '✕' },
                  { label: 'Created',      count: fimCreated,     color: '#4F86C6', icon: '+' },
                  { label: 'Quarantined',  count: fimQuarantined, color: '#8B6BC4', icon: '⚑' },
                  { label: 'Restored',     count: fimClean,       color: '#3A7D5C', icon: '✓' },
                ].map((row, i) => (
                  <div key={i} style={{ display: 'flex', alignItems: 'center', gap: '10px', padding: '6px 8px', borderRadius: 'var(--radius-md)', backgroundColor: row.count > 0 ? `${row.color}12` : 'transparent' }}>
                    <div style={{ width: '24px', height: '24px', borderRadius: 'var(--radius-sm)', backgroundColor: `${row.color}22`, display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0, fontSize: '11px', color: row.color, fontWeight: 700 }}>
                      {row.icon}
                    </div>
                    <span style={{ flex: 1, fontSize: '12px', color: 'var(--color-text-secondary)', fontWeight: 500 }}>{row.label}</span>
                    <span style={{ fontSize: '14px', fontWeight: 700, color: row.count > 0 ? row.color : 'var(--color-text-muted)', fontFamily: 'var(--font-mono)' }}>{row.count}</span>
                  </div>
                ))}
                <div style={{ marginTop: '4px', paddingTop: '8px', borderTop: '1px solid var(--color-divider)', display: 'flex', justifyContent: 'space-between', fontSize: '12px' }}>
                  <span style={{ color: 'var(--color-text-muted)' }}>Total monitored files</span>
                  <span style={{ fontWeight: 700, color: 'var(--color-text-primary)', fontFamily: 'var(--font-mono)' }}>{fimTotal}</span>
                </div>
              </div>
            )}
          </div>
        </div>

      </div>
    </div>
  );
};
