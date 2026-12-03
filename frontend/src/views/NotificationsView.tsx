import React, { useState } from 'react';
import { Icons } from '../components/common/Icons';

interface NotificationsViewProps {
  apiBase?: string;
}

export const NotificationsView: React.FC<NotificationsViewProps> = ({
  apiBase: _apiBase = 'http://127.0.0.1:8000',
}) => {
  const [botToken,   setBotToken]   = useState(() => localStorage.getItem('hids_telegram_token') || '');
  const [chatId,     setChatId]     = useState(() => localStorage.getItem('hids_telegram_chat_id') || '');
  const [threshold,  setThreshold]  = useState(() => localStorage.getItem('hids_telegram_threshold') || 'HIGH');
  const [showToken,  setShowToken]  = useState(false);

  // SMTP
  const [smtpEnabled,  setSmtpEnabled]  = useState(false);
  const [smtpHost,     setSmtpHost]     = useState('smtp.gmail.com');
  const [smtpPort,     setSmtpPort]     = useState('587');
  const [smtpUser,     setSmtpUser]     = useState('');
  const [smtpPass,     setSmtpPass]     = useState('');
  const [smtpFrom,     setSmtpFrom]     = useState('');

  // Status
  const [testStatus,  setTestStatus]  = useState<{ ok: boolean; msg: string } | null>(null);
  const [testing,     setTesting]     = useState(false);
  const [saving,      setSaving]      = useState(false);

  const handleSave = () => {
    setSaving(true);
    localStorage.setItem('hids_telegram_token',     botToken);
    localStorage.setItem('hids_telegram_chat_id',   chatId);
    localStorage.setItem('hids_telegram_threshold', threshold);
    setTimeout(() => setSaving(false), 600);
  };

  // Bug #6 fix: use real Telegram Bot API if configured, or report actual missing backend
  const handleSendTest = async () => {
    if (!botToken || !chatId) {
      setTestStatus({ ok: false, msg: 'Configure Bot Token and Chat ID first.' });
      return;
    }
    setTesting(true);
    setTestStatus(null);
    try {
      const msg = encodeURIComponent(
        `🔔 [SENTINEL.HIDS] Test alert from HIDS Enterprise at ${new Date().toISOString()}`
      );
      const res = await fetch(
        `https://api.telegram.org/bot${botToken}/sendMessage?chat_id=${chatId}&text=${msg}`,
        { method: 'GET' }
      );
      const data = await res.json();
      if (data.ok) {
        setTestStatus({ ok: true, msg: `Message delivered. Telegram message ID: ${data.result?.message_id}` });
      } else {
        setTestStatus({ ok: false, msg: `Telegram error: ${data.description || JSON.stringify(data)}` });
      }
    } catch (e) {
      setTestStatus({ ok: false, msg: `Network error: ${e}` });
    } finally {
      setTesting(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div className="page-header">
        <div className="page-header-left">
          <div className="page-title">Notification Settings</div>
          <div className="page-subtitle">Configure alert dispatch over Telegram Bot API and SMTP email</div>
        </div>
      </div>

      {/* Telegram Section */}
      <div className="card" style={{ maxWidth: 680 }}>
        <div className="card-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Icons.Bell size={15} color="var(--color-primary)" />
            <span style={{ fontWeight: 600, fontSize: '13px', color: 'var(--color-text-primary)' }}>
              Telegram Bot Notifications
            </span>
          </div>
          <span className="badge badge-info">Outbound Channel</span>
        </div>
        <div className="card-body" style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>

          <div>
            <label className="form-label">Bot Token</label>
            <div style={{ display: 'flex', gap: '8px' }}>
              <input
                type={showToken ? 'text' : 'password'}
                className="input font-mono"
                placeholder="123456789:AAH_random_bot_token"
                value={botToken}
                onChange={e => setBotToken(e.target.value)}
              />
              <button className="btn btn-secondary btn-sm" onClick={() => setShowToken(!showToken)}>
                <Icons.Eye size={12} /> {showToken ? 'Mask' : 'Reveal'}
              </button>
            </div>
          </div>

          <div>
            <label className="form-label">Chat / Channel ID</label>
            <input
              type="text"
              className="input font-mono"
              placeholder="-100123456789 or @soc_alerts"
              value={chatId}
              onChange={e => setChatId(e.target.value)}
            />
          </div>

          <div>
            <label className="form-label">Minimum Alert Severity</label>
            <select className="select" value={threshold} onChange={e => setThreshold(e.target.value)}>
              <option value="CRITICAL">Critical Only</option>
              <option value="HIGH">High & Critical (Recommended)</option>
              <option value="MEDIUM">Medium, High & Critical</option>
              <option value="ALL">All Anomalies</option>
            </select>
          </div>

          {testStatus && (
            <div style={{
              padding: '8px 12px',
              borderRadius: 'var(--radius-md)',
              backgroundColor: testStatus.ok ? 'var(--color-success-subtle)' : 'var(--color-critical-subtle)',
              border: `1px solid ${testStatus.ok ? 'rgba(67,214,160,0.3)' : 'rgba(255,107,117,0.3)'}`,
              color: testStatus.ok ? 'var(--color-success)' : 'var(--color-critical)',
              fontSize: '12px',
            }}>
              {testStatus.ok ? '✓ ' : '✗ '}{testStatus.msg}
            </div>
          )}

          <div style={{ display: 'flex', gap: '8px' }}>
            <button className="btn btn-primary" onClick={handleSave} disabled={saving}>
              {saving ? 'Saved!' : 'Save Settings'}
            </button>
            <button className="btn btn-secondary" onClick={handleSendTest} disabled={testing || !botToken || !chatId}>
              {testing ? 'Sending…' : 'Send Test Alert'}
            </button>
          </div>
        </div>
      </div>

      {/* SMTP Section */}
      <div className="card" style={{ maxWidth: 680 }}>
        <div className="card-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Icons.Activity size={15} color="var(--color-success)" />
            <span style={{ fontWeight: 600, fontSize: '13px', color: 'var(--color-text-primary)' }}>
              SMTP Email Alerts
            </span>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <span style={{ fontSize: '11px', color: 'var(--color-text-muted)' }}>
              Triggered automatically on Medium/High/Critical anomalies
            </span>
            <span className={`badge ${smtpEnabled ? 'badge-clean' : 'badge-neutral'}`}>
              {smtpEnabled ? 'ENABLED' : 'DISABLED'}
            </span>
          </div>
        </div>
        <div className="card-body" style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <input
              type="checkbox"
              id="smtp-enable"
              checked={smtpEnabled}
              onChange={e => setSmtpEnabled(e.target.checked)}
              style={{ accentColor: 'var(--color-primary)' }}
            />
            <label htmlFor="smtp-enable" style={{ fontSize: '12px', color: 'var(--color-text-secondary)', cursor: 'pointer' }}>
              Enable SMTP alert emails (requires backend SMTP configuration via .env)
            </label>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px', opacity: smtpEnabled ? 1 : 0.5, pointerEvents: smtpEnabled ? 'auto' : 'none' }}>
            <div>
              <label className="form-label">SMTP Host</label>
              <input type="text" className="input" value={smtpHost} onChange={e => setSmtpHost(e.target.value)} placeholder="smtp.gmail.com" />
            </div>
            <div>
              <label className="form-label">Port</label>
              <input type="text" className="input" value={smtpPort} onChange={e => setSmtpPort(e.target.value)} placeholder="587" />
            </div>
            <div>
              <label className="form-label">Username</label>
              <input type="text" className="input" value={smtpUser} onChange={e => setSmtpUser(e.target.value)} placeholder="user@domain.com" />
            </div>
            <div>
              <label className="form-label">Password</label>
              <input type="password" className="input" value={smtpPass} onChange={e => setSmtpPass(e.target.value)} placeholder="app-password" />
            </div>
            <div style={{ gridColumn: '1 / -1' }}>
              <label className="form-label">From Address</label>
              <input type="text" className="input" value={smtpFrom} onChange={e => setSmtpFrom(e.target.value)} placeholder="soc-alerts@sentinel.local" />
            </div>
          </div>

          <div style={{ padding: '8px 12px', borderRadius: 'var(--radius-md)', backgroundColor: 'var(--color-surface-secondary)', border: '1px solid var(--color-border)', fontSize: '11px', color: 'var(--color-text-muted)' }}>
            Note: SMTP delivery is executed by the backend engine on anomaly detection. Set SMTP_ENABLED=true, SMTP_HOST, SMTP_USERNAME, SMTP_PASSWORD, and SMTP_FROM_EMAIL in your backend .env file to activate.
          </div>
        </div>
      </div>
    </div>
  );
};
