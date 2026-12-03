import React, { useState } from 'react';
import { useTheme } from '../../context/ThemeContext';
import { Icons } from '../common/Icons';
import { NotificationPanel } from './NotificationPanel';
import { HeaderSearch } from './HeaderSearch';

interface HeaderProps {
  wsConnected: boolean;
  systemMode: any;
  collectorStatus: any;
  kpis: any;
  onToggleSidebar: () => void;
  sidebarOpen: boolean;
  currentPage: string;
  anomalies: any[];
  incidents: any[];
  endpoints: any[];
  auditLogs: any[];
  onNavigate: (page: string) => void;
  onSignOut?: () => void;
}

const PAGE_TITLES: Record<string, string> = {
  overview:        'Overview',
  events:          'Windows Event Logs',
  alerts:          'Alerts & Anomalies',
  endpoints:       'Endpoint Inventory',
  fim:             'File Integrity Monitor',
  malware:         'Malware Detection',
  rootkit:         'Rootkit Detection',
  vulnerabilities: 'Vulnerability Management',
  sca:             'Security Assessment',
  rules:           'Detection Rules',
  signatures:      'Signature Management',
  response:        'Active Response',
  notifications:   'Notifications',
  reports:         'Reports',
  health:          'System Health',
  audit:           'Audit Logs',
  users:           'User Roles',
  settings:        'Settings',
};

export const Header: React.FC<HeaderProps> = ({
  wsConnected, systemMode, collectorStatus, kpis,
  onToggleSidebar, sidebarOpen, currentPage,
  anomalies, incidents, endpoints, auditLogs, onNavigate, onSignOut,
}) => {
  const { theme, toggleTheme } = useTheme();
  const [notifOpen, setNotifOpen] = useState(false);

  const isAdmin   = Boolean(collectorStatus?.is_admin);
  const pageTitle = PAGE_TITLES[currentPage] || 'SENTINEL.HIDS';
  const userRole  = isAdmin ? 'Admin' : 'Analyst';

  return (
    <header style={{
      height: 'var(--header-height)',
      backgroundColor: 'var(--header-bg)',
      borderBottom: '1px solid var(--header-border)',
      padding: '0 20px',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'space-between',
      position: 'sticky',
      top: 0, zIndex: 40,
      flexShrink: 0,
      gap: '12px',
      background: 'var(--header-bg)',
      boxShadow: '0 1px 0 var(--header-border), 0 4px 20px rgba(0,0,0,0.3)',
    }}>

      {/* ── LEFT: page title ── */}
      <div style={{ display: 'flex', alignItems: 'center', gap: '10px', minWidth: 0, flexShrink: 0 }}>
        <div style={{ minWidth: 0 }}>
          <div style={{
            fontSize: '16px', fontWeight: 700, color: 'var(--color-text-primary)',
            letterSpacing: '-0.01em', lineHeight: 1.2, whiteSpace: 'nowrap',
            overflow: 'hidden', textOverflow: 'ellipsis',
          }}>
            {pageTitle}
          </div>
          <div style={{ fontSize: '11px', color: 'var(--color-text-muted)', marginTop: '1px', whiteSpace: 'nowrap' }}>
            {systemMode?.local_hostname || 'LOCAL'}&nbsp;·&nbsp;{(systemMode?.deployment_mode || 'standalone').toUpperCase()}
          </div>
        </div>
      </div>

      {/* ── CENTRE: search bar ── */}
      <div style={{ flex: 1, display: 'flex', justifyContent: 'center', minWidth: 0 }}>
        <HeaderSearch
          anomalies={anomalies}
          incidents={incidents}
          endpoints={endpoints}
          auditLogs={auditLogs}
          onNavigate={onNavigate}
        />
      </div>

      {/* ── RIGHT: metrics + role + notifications + theme ── */}
      <div style={{ display: 'flex', alignItems: 'center', gap: '6px', flexShrink: 0 }}>

        {/* WS status — compact, no colour */}
        <div className="metric-chip">
          <span className={`pulse-indicator ${wsConnected ? 'green' : 'red'}`}
            style={{ width: '6px', height: '6px' }} />
          <span className="chip-label">{wsConnected ? 'Live' : 'Offline'}</span>
        </div>

        {/* Neutral metric chips — INC / ALERTS / HOSTS */}
        <div className="metric-chip" title="Open incidents">
          <span className="chip-value">{kpis?.critical_incidents || 0}</span>
          <span className="chip-label">INC</span>
        </div>

        <div className="metric-chip" title="Active anomaly alerts">
          <span className="chip-value">{kpis?.open_anomalies || 0}</span>
          <span className="chip-label">Alerts</span>
        </div>

        <div className="metric-chip" title="Online endpoints">
          <span className="chip-value">{kpis?.online_endpoints || 1}</span>
          <span className="chip-label">Hosts</span>
        </div>

        {/* Thin separator */}
        <div style={{ width: 1, height: 18, backgroundColor: 'var(--color-border)', margin: '0 2px', flexShrink: 0 }} />

        {/* User role — neutral outlined badge */}
        <div style={{
          display: 'inline-flex', alignItems: 'center', gap: '5px',
          padding: '4px 10px',
          borderRadius: 'var(--radius-full)',
          border: '1px solid var(--chip-border)',
          backgroundColor: 'var(--chip-bg)',
          fontSize: '12px', fontWeight: 500, color: 'var(--color-text-secondary)',
          whiteSpace: 'nowrap',
        }}>
          <Icons.Users size={12} color="var(--color-text-muted)" />
          <span>{userRole}</span>
        </div>

        {/* Notification bell — collapsible panel */}
        <NotificationPanel
          isOpen={notifOpen}
          onClose={() => setNotifOpen(false)}
          onToggle={() => setNotifOpen(prev => !prev)}
          anomalies={anomalies}
          incidents={incidents}
          onNavigate={onNavigate}
        />

        {/* Theme toggle */}
        <button
          className="btn btn-ghost btn-icon"
          onClick={toggleTheme}
          title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
          aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
        >
          {theme === 'dark' ? <Icons.Sun size={16} /> : <Icons.Moon size={16} />}
        </button>

        {/* Sign out — next to theme toggle */}
        {onSignOut && (
          <button
            className="btn btn-ghost btn-icon"
            onClick={onSignOut}
            title="Sign out"
            aria-label="Sign out"
          >
            <Icons.LogOut size={16} />
          </button>
        )}
      </div>
    </header>
  );
};
