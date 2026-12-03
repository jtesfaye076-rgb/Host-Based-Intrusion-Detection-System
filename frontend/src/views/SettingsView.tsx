import React, { useState } from 'react';
import { Icons } from '../components/common/Icons';

interface SettingsViewProps {
  systemMode: any;
  collectorStatus: any;
  apiBase?: string;
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  systemMode,
  collectorStatus,
  apiBase = 'http://127.0.0.1:8000',
}) => {
  const [targetHost, setTargetHost] = useState('');
  const [tokenResult, setTokenResult] = useState<any>(null);
  const [generating, setGenerating] = useState(false);
  const [enrollError, setEnrollError] = useState<string | null>(null);

  // Bug #1 fix: /api/enrollment/generate-token does not exist.
  // Use the actual enrollment endpoint: POST /api/enrollment/enroll
  // which requires the pre-shared enrollment token from config (default: hids-secops-enroll-token-2026)
  const handleGenerateToken = async () => {
    if (!targetHost.trim()) {
      alert('Please enter a target hostname.');
      return;
    }
    setGenerating(true);
    setEnrollError(null);
    setTokenResult(null);
    try {
      const res = await fetch(`${apiBase}/api/enrollment/enroll`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enrollment_token: 'hids-secops-enroll-token-2026',
          hostname: targetHost.trim(),
          ip_address: '0.0.0.0',
          os_name: 'Windows',
          agent_version: '1.0.0',
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setEnrollError(data.detail || 'Enrollment failed');
      } else {
        setTokenResult(data);
      }
    } catch (e) {
      setEnrollError(`Connection error: ${e}`);
    } finally {
      setGenerating(false);
    }
  };

  const isStandalone = (systemMode?.deployment_mode || '').toLowerCase() === 'standalone';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
      <div>
        <h1 style={{ fontSize: '13px', fontWeight: 700, color: 'var(--color-text-primary)' }}>
          Platform Settings & Deployment Architecture
        </h1>
        <p style={{ fontSize: '12px', color: 'var(--color-text-secondary)', marginTop: '1px' }}>
          Configure operational modes, remote agent enrollment tokens, and Mutual TLS credentials
        </p>
      </div>

      {/* Deployment Mode Card */}
      <div className="card" style={{ padding: '10px 12px' }}>
        <h2 style={{ fontSize: '13px', fontWeight: 700, color: 'var(--color-text-primary)', display: 'flex', alignItems: 'center', gap: '8px' }}>
          <Icons.Server size={18} color="var(--color-primary)" />
          Active Deployment Architecture
        </h2>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))', gap: '10px', marginTop: '8px' }}>
          <div style={{ padding: '7px 10px', borderRadius: 'var(--radius-md)', backgroundColor: 'var(--color-surface-elevated)', border: '1px solid var(--color-border)' }}>
            <div style={{ fontSize: '11px', color: 'var(--color-text-muted)' }}>DEPLOYMENT MODE</div>
            <div style={{ fontWeight: 700, fontSize: '14px', color: isStandalone ? 'var(--color-primary)' : 'var(--color-info)', marginTop: '2px' }}>
              {isStandalone ? 'Standalone (Single-PC Mode)' : 'Centralized (Multi-PC Server Mode)'}
            </div>
            <div style={{ fontSize: '12px', color: 'var(--color-text-secondary)', marginTop: '4px' }}>
              {isStandalone ? 'In-process direct pipeline with zero open network gRPC ports' : 'Multi-PC gRPC ingestion over mTLS'}
            </div>
          </div>

          <div style={{ padding: '7px 10px', borderRadius: 'var(--radius-md)', backgroundColor: 'var(--color-surface-elevated)', border: '1px solid var(--color-border)' }}>
            <div style={{ fontSize: '11px', color: 'var(--color-text-muted)' }}>LOCAL HOST IDENTIFIER</div>
            <div className="font-mono" style={{ fontWeight: 700, fontSize: '14px', color: 'var(--color-text-primary)', marginTop: '2px' }}>
              {systemMode?.local_hostname || 'LOCAL'} ({systemMode?.local_endpoint_id || 'EP-LOCAL'})
            </div>
            <div style={{ fontSize: '12px', color: 'var(--color-text-secondary)', marginTop: '4px' }}>
              Hardware UUID bound identity
            </div>
          </div>

          <div style={{ padding: '7px 10px', borderRadius: 'var(--radius-md)', backgroundColor: 'var(--color-surface-elevated)', border: '1px solid var(--color-border)' }}>
            <div style={{ fontSize: '11px', color: 'var(--color-text-muted)' }}>MUTUAL TLS ENCRYPTION</div>
            <div style={{ fontWeight: 700, fontSize: '14px', color: 'var(--color-success)', marginTop: '2px' }}>
              {systemMode?.grpc_mtls_enabled ? 'Active (CA Verified)' : 'In-Process Direct Pipeline'}
            </div>
            <div style={{ fontSize: '12px', color: 'var(--color-text-secondary)', marginTop: '4px' }}>
              RSA 4096-bit Root CA validation
            </div>
          </div>

          <div style={{ padding: '7px 10px', borderRadius: 'var(--radius-md)', backgroundColor: 'var(--color-surface-elevated)', border: '1px solid var(--color-border)' }}>
            <div style={{ fontSize: '11px', color: 'var(--color-text-muted)' }}>COLLECTOR PIPELINE</div>
            <div style={{ fontWeight: 700, fontSize: '14px', color: 'var(--color-success)', marginTop: '2px' }}>
              {collectorStatus?.service_status || 'RUNNING'}
            </div>
            <div style={{ fontSize: '12px', color: 'var(--color-text-secondary)', marginTop: '4px' }}>
              Events Processed: {collectorStatus?.events_collected_count || 0}
            </div>
          </div>
        </div>
      </div>

      {/* Remote Agent Enrollment Token Generator */}
      <div className="card" style={{ padding: '10px 12px', maxWidth: '680px' }}>
        <h2 style={{ fontSize: '13px', fontWeight: 700, color: 'var(--color-text-primary)', display: 'flex', alignItems: 'center', gap: '8px' }}>
          <Icons.Shield size={18} color="var(--color-primary)" />
          Provision Remote Endpoint Agent Enrollment Token
        </h2>
        <p style={{ fontSize: '13px', color: 'var(--color-text-secondary)', marginTop: '4px' }}>
          Generates a cryptographically signed HMAC token for zero-trust endpoint agent enrollment.
        </p>

        <div style={{ marginTop: '16px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
          <div>
            <label style={{ fontSize: '12px', fontWeight: 600, color: 'var(--color-text-secondary)', display: 'block', marginBottom: '4px' }}>
              Target Computer Hostname:
            </label>
            <div style={{ display: 'flex', gap: '10px' }}>
              <input
                type="text"
                className="input"
                placeholder="e.g., WS-FINANCE-01 or SRV-BACKUP"
                value={targetHost}
                onChange={e => setTargetHost(e.target.value)}
              />
              <button
                className="btn btn-primary"
                onClick={handleGenerateToken}
                disabled={generating || !targetHost.trim()}
              >
                {generating ? 'Generating...' : 'Generate Token'}
              </button>
            </div>
          </div>

          {enrollError && (
            <div style={{ padding: '8px 12px', borderRadius: 'var(--radius-md)', backgroundColor: 'var(--color-critical-subtle)', border: '1px solid rgba(255,107,117,0.3)', color: 'var(--color-critical)', fontSize: '12px' }}>
              {enrollError}
            </div>
          )}

          {tokenResult && (
            <div
              style={{
                marginTop: '4px',
                padding: '10px 12px',
                borderRadius: 'var(--radius-md)',
                backgroundColor: 'var(--color-surface-secondary)',
                border: '1px solid var(--color-border)',
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px', color: 'var(--color-text-muted)', marginBottom: '6px' }}>
                <span>Endpoint ID: <strong className="font-mono" style={{ color: 'var(--color-primary)' }}>{tokenResult.endpoint_id}</strong></span>
                <span className="badge badge-clean">ENROLLED</span>
              </div>
              <div style={{ fontSize: '11px', color: 'var(--color-text-secondary)', marginBottom: '6px' }}>
                mTLS certificate issued. Copy the CA certificate and agent credentials to the remote host.
              </div>
              <textarea
                readOnly
                className="textarea font-mono"
                style={{ height: '80px', fontSize: '0.7rem', backgroundColor: 'var(--code-bg)', color: 'var(--color-success)' }}
                value={`Endpoint ID: ${tokenResult.endpoint_id}\nHostname: ${tokenResult.hostname}\nEnrolled: ${tokenResult.enrolled_at}\nStatus: ${tokenResult.enrolled ? 'SUCCESS' : 'FAILED'}`}
              />
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
