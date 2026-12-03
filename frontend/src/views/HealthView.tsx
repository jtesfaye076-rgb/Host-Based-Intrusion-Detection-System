import React, { useState, useEffect } from 'react';
import { Icons } from '../components/common/Icons';

interface HealthViewProps {
  systemMode: any;
  collectorStatus: any;
  onRefresh: () => void;
}

export const HealthView: React.FC<HealthViewProps> = ({
  systemMode,
  collectorStatus,
  onRefresh,
}) => {
  const [preflightData, setPreflightData] = useState<any>(null);
  const [loading, setLoading] = useState(false);

  const fetchPreflight = async () => {
    setLoading(true);
    try {
      const res = await fetch('http://127.0.0.1:8000/api/system/preflight').then(r => r.json());
      setPreflightData(res);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchPreflight();
  }, []);

  const isAdmin = Boolean(collectorStatus?.is_admin);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
      <div className="page-header">
        <div>
          <h1 style={{ fontSize: '13px', fontWeight: 700, color: 'var(--color-text-primary)' }}>
            System Diagnostics & Collector Health
          </h1>
          <p style={{ fontSize: '12px', color: 'var(--color-text-secondary)', marginTop: '1px' }}>
            Comprehensive pre-flight integrity verification, collector thread telemetry, and privilege diagnostics
          </p>
        </div>

        <button className="btn btn-secondary" onClick={() => { onRefresh(); fetchPreflight(); }}>
          <Icons.Refresh size={14} /> Run Diagnostics
        </button>
      </div>

      {/* Top Health Status Cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))', gap: '10px' }}>
        <div className="card" style={{ padding: '8px 12px' }}>
          <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--color-text-secondary)', textTransform: 'uppercase' }}>
            Process Privilege Integrity
          </div>
          <div style={{ fontSize: '15px', fontWeight: 800, marginTop: '4px', color: isAdmin ? 'var(--color-success)' : 'var(--color-warning)' }}>
            {isAdmin ? 'High / Administrator' : 'Standard User (Restricted)'}
          </div>
          <div style={{ fontSize: '11px', color: 'var(--color-text-muted)', marginTop: '4px' }}>
            {isAdmin ? 'Full Security Event Log & raw kernel access' : 'Security Log degraded (Error 1314)'}
          </div>
        </div>

        <div className="card" style={{ padding: '8px 12px' }}>
          <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--color-text-secondary)', textTransform: 'uppercase' }}>
            Deployment Architecture
          </div>
          <div style={{ fontSize: '15px', fontWeight: 800, marginTop: '4px', color: 'var(--color-primary)' }}>
            {(systemMode?.deployment_mode || 'STANDALONE').toUpperCase()}
          </div>
          <div style={{ fontSize: '11px', color: 'var(--color-text-muted)', marginTop: '4px' }}>
            Host: <strong className="font-mono">{systemMode?.local_hostname || 'LOCAL'}</strong>
          </div>
        </div>

        <div className="card" style={{ padding: '8px 12px' }}>
          <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--color-text-secondary)', textTransform: 'uppercase' }}>
            Local Collector Status
          </div>
          <div style={{ fontSize: '15px', fontWeight: 800, marginTop: '4px', color: 'var(--color-success)' }}>
            {collectorStatus?.service_status || 'RUNNING'}
          </div>
          <div style={{ fontSize: '11px', color: 'var(--color-text-muted)', marginTop: '4px' }}>
            Events Ingested: <strong className="font-mono">{collectorStatus?.events_collected_count || 0}</strong>
          </div>
        </div>

        <div className="card" style={{ padding: '8px 12px' }}>
          <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--color-text-secondary)', textTransform: 'uppercase' }}>
            Database Storage Subsystem
          </div>
          <div style={{ fontSize: '15px', fontWeight: 800, marginTop: '4px', color: 'var(--color-primary)' }}>
            SQLite (WAL Mode)
          </div>
          <div style={{ fontSize: '11px', color: 'var(--color-text-muted)', marginTop: '4px' }}>
            Foreign keys & concurrent write enabled
          </div>
        </div>
      </div>

      {/* Pre-Flight Diagnostics Table */}
      <div className="card" style={{ display: 'flex', flexDirection: 'column' }}>
        <div className="card-header">
          <div>
            <div style={{ fontWeight: 600, fontSize: '13px', color: 'var(--color-text-primary)' }}>
              Pre-Flight Diagnostic Checks
            </div>
            <div style={{ fontSize: '12px', color: 'var(--color-text-secondary)' }}>
              Evaluates critical OS, filesystem, database, and library dependencies
            </div>
          </div>
          {loading && <span style={{ fontSize: '12px', color: 'var(--color-text-muted)' }}>Evaluating...</span>}
        </div>

        <div className="table-container" style={{ border: 'none', borderRadius: 0 }}>
          <table className="table">
            <thead>
              <tr>
                <th>Status</th>
                <th>Component</th>
                <th>Diagnostic Details</th>
                <th>Impact & Recommendations</th>
              </tr>
            </thead>
            <tbody>
              {(preflightData?.checks || []).map((chk: any, idx: number) => (
                <tr key={idx}>
                  <td>
                    <span className={`badge ${chk.status === 'PASS' ? 'badge-clean' : chk.status === 'WARN' ? 'badge-warning' : 'badge-critical'}`}>
                      {chk.status}
                    </span>
                  </td>
                  <td style={{ fontWeight: 600 }}>{chk.component}</td>
                  <td className="font-mono" style={{ fontSize: '12px' }}>{chk.details}</td>
                  <td style={{ fontSize: '12px', color: 'var(--color-text-secondary)' }}>{chk.recommendation || 'Operational'}</td>
                </tr>
              ))}
              {(!preflightData?.checks || preflightData.checks.length === 0) && (
                <tr>
                  <td colSpan={4} style={{ padding: '10px 12px', textAlign: 'center', color: 'var(--color-text-muted)' }}>
                    Loading diagnostic checks...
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
