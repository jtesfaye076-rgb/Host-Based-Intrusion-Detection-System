import React from 'react';
import { Icons } from '../components/common/Icons';

interface AlertsViewProps {
  incidents: any[];
  anomalies: any[];
  onAcknowledgeAnomaly: (id: number) => void;
  onResolveAnomaly: (id: number) => void;
  onRefresh: () => void;
}

export const AlertsView: React.FC<AlertsViewProps> = ({
  incidents,
  anomalies,
  onAcknowledgeAnomaly,
  onResolveAnomaly,
  onRefresh,
}) => {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
      <div className="page-header">
        <div>
          <h1 style={{ fontSize: '13px', fontWeight: 700, color: 'var(--color-text-primary)' }}>
            Security Alerts & Mathematical Anomalies Console
          </h1>
          <p style={{ fontSize: '12px', color: 'var(--color-text-secondary)', marginTop: '1px' }}>
            Multi-signal correlated incidents and Gaussian Z-Score behavioral deviations with plain-English evidence
          </p>
        </div>

        <button className="btn btn-secondary" onClick={onRefresh}>
          <Icons.Refresh size={13} /> Refresh Alerts
        </button>
      </div>

      {/* 1. Multi-Signal Correlated Incidents Section */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <h2 style={{ fontSize: '13px', fontWeight: 700, color: 'var(--color-text-primary)', display: 'flex', alignItems: 'center', gap: '6px' }}>
            <Icons.Crosshair size={16} color="var(--color-critical)" />
            Multi-Signal Correlated Incidents ({incidents.length})
          </h2>
          <span className="badge badge-critical">1-Hour Temporal Window</span>
        </div>

        {incidents.length === 0 ? (
          <div className="card" style={{ padding: '10px 12px', textAlign: 'center', color: 'var(--color-text-muted)' }}>
            No converged multi-signal threats detected within current 1-hour temporal window.
          </div>
        ) : (
          incidents.map(inc => (
            <div
              key={inc.id}
              className="card"
              style={{
                padding: '8px 10px',
                borderLeft: '4px solid var(--color-critical)',
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                    <span className="font-mono" style={{ fontSize: '11px', color: 'var(--color-critical)', fontWeight: 700 }}>
                      {inc.incident_uuid}
                    </span>
                    <span className="badge badge-critical">{inc.severity}</span>
                  </div>
                  <div style={{ fontWeight: 700, fontSize: '15px', color: 'var(--color-text-primary)', marginTop: '2px' }}>
                    {inc.title}
                  </div>
                </div>
                <span className="badge badge-warning">{inc.status}</span>
              </div>

              <p style={{ fontSize: '12px', color: 'var(--color-text-secondary)', marginTop: '4px' }}>
                {inc.description}
              </p>

              <div style={{ marginTop: '4px', display: 'flex', gap: '5px', flexWrap: 'wrap' }}>
                {(inc.signals || []).map((sig: any, idx: number) => (
                  <span key={idx} className="badge badge-high" style={{ fontSize: '10px' }}>
                    {sig.rule_id}: {sig.title}
                  </span>
                ))}
              </div>
            </div>
          ))
        )}
      </div>

      {/* 2. Explainable Gaussian Z-Score Anomalies Section */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', marginTop: '4px' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <div>
            <h2 style={{ fontSize: '13px', fontWeight: 700, color: 'var(--color-text-primary)', display: 'flex', alignItems: 'center', gap: '6px' }}>
              <Icons.AlertTriangle size={16} color="var(--color-warning)" />
              Behavioral Z-Score Anomalies ({anomalies.length})
            </h2>
            <div style={{ fontSize: '11px', color: 'var(--color-text-muted)' }}>
              Formula: <code>z = (observed - baseline_mean) / baseline_std_dev</code>
            </div>
          </div>
        </div>

        {anomalies.map(a => (
          <div key={a.id} className="card" style={{ padding: '8px 10px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                <span className={`badge ${
                  a.severity === 'CRITICAL' ? 'badge-critical' :
                  a.severity === 'HIGH' ? 'badge-high' :
                  a.severity === 'MEDIUM' ? 'badge-medium' : 'badge-clean'
                }`}>
                  {a.severity}
                </span>
                <span className="badge badge-neutral">{a.detection_type}</span>
                <span className="font-mono" style={{ fontWeight: 700, fontSize: '12px', color: 'var(--color-text-primary)' }}>
                  {a.rule_id}
                </span>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <span className="font-mono" style={{ fontSize: '11px', color: 'var(--color-text-muted)' }}>
                  Host: {a.endpoint_id}
                </span>
                <span className={`badge ${a.status === 'OPEN' ? 'badge-critical' : 'badge-clean'}`}>
                  {a.status}
                </span>
              </div>
            </div>

            <div style={{ fontWeight: 600, fontSize: '13px', color: 'var(--color-text-primary)', marginTop: '5px' }}>
              {a.title}
            </div>

            <div
              style={{
                marginTop: '4px',
                padding: '8px 12px',
                borderRadius: 'var(--radius-md)',
                backgroundColor: 'var(--color-surface-elevated)',
                border: '1px solid var(--color-border)',
                fontSize: '12px',
                lineHeight: 1.5,
              }}
            >
              <strong style={{ color: 'var(--color-primary)' }}>Explainable Evidence: </strong>
              <span style={{ color: 'var(--color-text-primary)' }}>{a.plain_english_evidence}</span>
            </div>

            {a.z_score !== null && a.z_score !== undefined && (
              <div
                style={{
                  display: 'flex',
                  gap: '8px',
                  marginTop: '4px',
                  fontSize: '11px',
                  color: 'var(--color-text-secondary)',
                  flexWrap: 'wrap',
                }}
              >
                <span>Observed: <strong className="font-mono" style={{ color: 'var(--color-text-primary)' }}>{a.observed_value}</strong></span>
                <span>Baseline Mean (μ): <strong className="font-mono" style={{ color: 'var(--color-text-primary)' }}>{a.baseline_mean}</strong></span>
                <span>Baseline StdDev (σ): <strong className="font-mono" style={{ color: 'var(--color-text-primary)' }}>{a.baseline_std_dev}</strong></span>
                <span>Z-Score Deviation: <strong className="font-mono" style={{ color: Math.abs(a.z_score) >= 7 ? 'var(--color-critical)' : 'var(--color-warning)' }}>{a.z_score}σ</strong></span>
              </div>
            )}

            <div style={{ display: 'flex', gap: '6px', marginTop: '4px' }}>
              {a.status === 'OPEN' && (
                <button
                  className="btn btn-secondary btn-sm"
                  onClick={() => onAcknowledgeAnomaly(a.id)}
                >
                  <Icons.Check size={12} /> Acknowledge Alert
                </button>
              )}
              {a.status !== 'RESOLVED' && (
                <button
                  className="btn btn-primary btn-sm"
                  onClick={() => onResolveAnomaly(a.id)}
                >
                  <Icons.Check size={12} /> Mark Resolved
                </button>
              )}
            </div>
          </div>
        ))}

        {anomalies.length === 0 && (
          <div className="card" style={{ padding: '8px 10px', textAlign: 'center', color: 'var(--color-text-muted)' }}>
            No behavioral anomalies recorded. Statistical indicators remain within expected baselines.
          </div>
        )}
      </div>
    </div>
  );
};
