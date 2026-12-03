import React, { useState } from 'react';
import { Icons } from '../common/Icons';
import { ConfirmDialog } from '../common/ConfirmDialog';

export type NavPageId =
  | 'overview' | 'events' | 'alerts' | 'endpoints' | 'fim'
  | 'malware' | 'rootkit' | 'vulnerabilities' | 'sca'
  | 'rules' | 'signatures' | 'response' | 'notifications'
  | 'reports' | 'health' | 'audit' | 'users' | 'settings';

interface SidebarProps {
  activePage: NavPageId;
  onSelectPage: (page: NavPageId) => void;
  isOpen: boolean;
  onToggle: () => void;
  onCloseMobile: () => void;
  onSignOut?: () => void;
}

interface NavItem {
  id: NavPageId;
  label: string;
  icon: React.ComponentType<{ size?: number; color?: string; className?: string }>;
}

interface NavSection {
  title: string;
  items: NavItem[];
}

const SECTIONS: NavSection[] = [
  {
    title: 'Overview',
    items: [{ id: 'overview', label: 'Dashboard', icon: Icons.Dashboard }],
  },
  {
    title: 'Monitoring',
    items: [
      { id: 'events',          label: 'Events',              icon: Icons.Activity },
      { id: 'alerts',          label: 'Alerts & Anomalies',  icon: Icons.AlertTriangle },
      { id: 'endpoints',       label: 'Endpoints',           icon: Icons.Server },
      { id: 'fim',             label: 'File Integrity',      icon: Icons.FileCheck },
      { id: 'malware',         label: 'Malware Detection',   icon: Icons.Crosshair },
      { id: 'rootkit',         label: 'Rootkit Detection',   icon: Icons.HardDrive },
      { id: 'vulnerabilities', label: 'Vulnerabilities',     icon: Icons.ShieldAlert },
      { id: 'sca',             label: 'Security Assessment', icon: Icons.ClipboardCheck },
    ],
  },
  {
    title: 'Management',
    items: [
      { id: 'rules',         label: 'Detection Rules', icon: Icons.Sliders },
      { id: 'signatures',    label: 'Signatures',      icon: Icons.Terminal },
      { id: 'response',      label: 'Active Response', icon: Icons.Zap },
      { id: 'notifications', label: 'Notifications',   icon: Icons.Bell },
      { id: 'reports',       label: 'Reports',         icon: Icons.Download },
    ],
  },
  {
    title: 'System',
    items: [
      { id: 'health',   label: 'System Health', icon: Icons.HeartPulse },
      { id: 'audit',    label: 'Audit Logs',    icon: Icons.History },
      { id: 'users',    label: 'User Roles',    icon: Icons.Users },
      { id: 'settings', label: 'Settings',      icon: Icons.Settings },
    ],
  },
];

// All items flat for collapsed icon-only view
const ALL_ITEMS: NavItem[] = SECTIONS.flatMap(s => s.items);

export const Sidebar: React.FC<SidebarProps> = ({
  activePage, onSelectPage, isOpen, onToggle, onCloseMobile, onSignOut,
}) => {
  const [confirmSignOut, setConfirmSignOut] = useState(false);
  const [tooltip, setTooltip] = useState<{ id: string; y: number } | null>(null);
  const isMobile = typeof window !== 'undefined' && window.innerWidth < 1024;

  // ── COLLAPSED (icon-only) sidebar ──────────────────────────────────────────
  if (!isOpen) {
    return (
      <>
        {/* Collapsed shell */}
        <div style={{
          width: '56px',
          minWidth: '56px',
          backgroundColor: 'var(--sidebar-bg)',
          borderRight: '1px solid var(--sidebar-border)',
          borderRadius: '0 20px 20px 0',
          boxShadow: '4px 0 24px rgba(0,0,0,0.25)',
          position: 'fixed',
          top: 0, left: 0,
          height: '100vh',
          zIndex: 50,
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          paddingTop: '12px',
          paddingBottom: '12px',
          overflowY: 'auto',
          overflowX: 'hidden',
        }}>

          {/* Brand icon only */}
          <div style={{
            width: '32px', height: '32px',
            borderRadius: '8px',
            backgroundColor: 'var(--color-primary-subtle)',
            border: '1px solid var(--color-border)',
            display: 'flex', alignItems: 'center', justifyContent: 'center',
            marginBottom: '8px', flexShrink: 0,
          }}>
            <Icons.Shield size={16} color="var(--color-primary)" />
          </div>

          {/* Expand button — below brand icon */}
          <button
            onClick={onToggle}
            title="Expand navigation"
            aria-label="Expand navigation"
            style={{
              width: '32px', height: '32px',
              borderRadius: '8px',
              border: '1px solid var(--color-border)',
              backgroundColor: 'var(--color-surface-secondary)',
              display: 'flex', alignItems: 'center', justifyContent: 'center',
              cursor: 'pointer',
              color: 'var(--color-text-secondary)',
              marginBottom: '14px', flexShrink: 0,
              transition: 'all var(--transition-fast)',
            }}
            onMouseEnter={e => {
              (e.currentTarget as HTMLElement).style.backgroundColor = 'var(--color-surface-hover)';
              (e.currentTarget as HTMLElement).style.borderColor = 'var(--nav-item-active-accent)';
              (e.currentTarget as HTMLElement).style.color = 'var(--nav-item-active-accent)';
            }}
            onMouseLeave={e => {
              (e.currentTarget as HTMLElement).style.backgroundColor = 'var(--color-surface-secondary)';
              (e.currentTarget as HTMLElement).style.borderColor = 'var(--color-border)';
              (e.currentTarget as HTMLElement).style.color = 'var(--color-text-secondary)';
            }}
          >
            <Icons.PanelRightOpen size={15} />
          </button>

          {/* Divider */}
          <div style={{ width: '28px', height: '1px', backgroundColor: 'var(--color-divider)', marginBottom: '10px', flexShrink: 0 }} />

          {/* Icon-only nav items */}
          <div style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: '2px', width: '100%', alignItems: 'center', padding: '0 6px', overflowY: 'auto', position: 'relative' }}>
            {ALL_ITEMS.map(item => {
              const isActive = activePage === item.id;
              const Ico = item.icon;
              return (
                <div key={item.id} style={{ position: 'relative', width: '100%' }}>
                  <button
                    onClick={() => { onSelectPage(item.id); if (isMobile) onCloseMobile(); }}
                    onMouseEnter={e => {
                      setTooltip({ id: item.id, y: (e.currentTarget as HTMLElement).getBoundingClientRect().top });
                      if (!isActive) {
                        (e.currentTarget as HTMLElement).style.backgroundColor = 'var(--color-surface-hover)';
                      }
                    }}
                    onMouseLeave={e => {
                      setTooltip(null);
                      if (!isActive) {
                        (e.currentTarget as HTMLElement).style.backgroundColor = isActive ? 'var(--nav-item-active-bg)' : 'transparent';
                      }
                    }}
                    title={item.label}
                    aria-label={item.label}
                    style={{
                      width: '100%',
                      height: '32px',
                      borderRadius: '8px',
                      border: 'none',
                      backgroundColor: isActive ? 'var(--nav-item-active-bg)' : 'transparent',
                      display: 'flex', alignItems: 'center', justifyContent: 'center',
                      cursor: 'pointer',
                      position: 'relative',
                      transition: 'background-color var(--transition-fast)',
                      flexShrink: 0,
                    }}
                  >
                    {/* Active left bar */}
                    {isActive && (
                      <span style={{
                        position: 'absolute', left: 0,
                        top: '15%', height: '70%', width: '3px',
                        backgroundColor: 'var(--nav-item-active-accent)',
                        borderRadius: '0 3px 3px 0',
                      }} />
                    )}
                    <Ico
                      size={16}
                      color={isActive ? 'var(--nav-item-active-accent)' : 'var(--color-text-muted)'}
                    />
                  </button>
                </div>
              );
            })}
          </div>

          {/* Status dot at bottom */}
          <div style={{ flexShrink: 0, marginTop: '8px' }}>
            <div style={{
              width: '8px', height: '8px', borderRadius: '50%',
              backgroundColor: 'var(--color-success)',
              boxShadow: '0 0 6px var(--color-success)',
            }} />
          </div>
        </div>

        {/* Spacer so main content isn't hidden under collapsed sidebar */}
        <div style={{ width: '56px', minWidth: '56px', flexShrink: 0 }} />

        {confirmSignOut && (
          <ConfirmDialog
            title="Sign Out"
            message="Are you sure you want to sign out of SENTINEL.HIDS?"
            confirmLabel="Sign Out" cancelLabel="Cancel" danger
            onConfirm={() => { setConfirmSignOut(false); onSignOut?.(); }}
            onCancel={() => setConfirmSignOut(false)}
          />
        )}
      </>
    );
  }

  // ── EXPANDED sidebar ────────────────────────────────────────────────────────
  return (
    <>
      {isMobile && (
        <div onClick={onCloseMobile}
          style={{ position: 'fixed', inset: 0, backgroundColor: 'rgba(0,0,0,0.6)', zIndex: 45 }} />
      )}

      <div className="sidebar-shell">
        <aside className="sidebar-inner">

          {/* ── Brand ── */}
          <div className="sidebar-brand" style={{ flexDirection: 'column', alignItems: 'flex-start', gap: '8px', paddingTop: '14px', paddingBottom: '10px', height: 'auto' }}>
            {/* Brand row */}
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px', width: '100%' }}>
              <div className="sidebar-brand-icon">
                <Icons.Shield size={16} color="var(--color-primary)" />
              </div>
              <div>
                <div className="sidebar-brand-name">
                  SENTINEL<span style={{ color: 'var(--color-primary)' }}>.HIDS</span>
                </div>
                <div className="sidebar-brand-sub">Enterprise EDR</div>
              </div>
            </div>

            {/* Collapse button — below brand name, left-aligned */}
            <button
              onClick={onToggle}
              title="Collapse navigation"
              aria-label="Collapse navigation"
              style={{
                display: 'flex', alignItems: 'center', gap: '6px',
                padding: '4px 8px',
                borderRadius: '6px',
                border: '1px solid var(--color-border)',
                backgroundColor: 'transparent',
                cursor: 'pointer',
                color: 'var(--color-text-muted)',
                fontSize: '11px',
                fontFamily: 'var(--font-sans)',
                fontWeight: 500,
                transition: 'all var(--transition-fast)',
                marginLeft: '2px',
              }}
              onMouseEnter={e => {
                (e.currentTarget as HTMLElement).style.backgroundColor = 'var(--color-surface-hover)';
                (e.currentTarget as HTMLElement).style.color = 'var(--color-text-primary)';
              }}
              onMouseLeave={e => {
                (e.currentTarget as HTMLElement).style.backgroundColor = 'transparent';
                (e.currentTarget as HTMLElement).style.color = 'var(--color-text-muted)';
              }}
            >
              <Icons.PanelLeftClose size={13} />
              <span>Collapse</span>
            </button>
          </div>

          {/* ── Nav ── */}
          <nav className="sidebar-nav">
            {SECTIONS.map(section => (
              <div key={section.title} className="sidebar-section">
                <div className="sidebar-section-label">{section.title}</div>
                <div className="sidebar-section-items">
                  {section.items.map(item => {
                    const isActive = activePage === item.id;
                    const Ico = item.icon;
                    return (
                      <button
                        key={item.id}
                        className={`sidebar-nav-item${isActive ? ' active' : ''}`}
                        onClick={() => { onSelectPage(item.id); if (isMobile) onCloseMobile(); }}
                      >
                        {isActive && <span className="sidebar-nav-indicator" />}
                        <span className="sidebar-nav-icon-wrap" style={{
                          backgroundColor: isActive ? 'var(--color-primary-subtle)' : 'transparent',
                        }}>
                          <Ico size={14} color={isActive ? 'var(--nav-item-active-accent)' : 'var(--color-text-muted)'} />
                        </span>
                        <span className="sidebar-nav-label">{item.label}</span>
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
          </nav>

          {/* ── Footer ── */}
          <div className="sidebar-footer">
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <div style={{
                width: '7px', height: '7px', borderRadius: '50%',
                backgroundColor: 'var(--color-success)',
                boxShadow: '0 0 6px var(--color-success)',
                flexShrink: 0,
              }} />
              <div>
                <div style={{ fontSize: '11px', fontWeight: 600, color: 'var(--color-text-primary)', lineHeight: 1.2 }}>
                  SENTINEL.HIDS
                </div>
                <div style={{ fontSize: '10px', color: 'var(--color-text-muted)', marginTop: '1px' }}>
                  v1.0.0 · System Operational
                </div>
              </div>
            </div>
          </div>

        </aside>
      </div>

      {confirmSignOut && (
        <ConfirmDialog
          title="Sign Out"
          message="Are you sure you want to sign out of SENTINEL.HIDS?"
          confirmLabel="Sign Out" cancelLabel="Cancel" danger
          onConfirm={() => { setConfirmSignOut(false); onSignOut?.(); }}
          onCancel={() => setConfirmSignOut(false)}
        />
      )}
    </>
  );
};
