import React, { useEffect, useRef, useCallback } from 'react';
import { Icons } from '../common/Icons';

interface NotifItem {
  id: string;
  title: string;
  meta: string;        // e.g. "3m ago · CRITICAL"
  color: string;       // dot color CSS value
  unread: boolean;
  page?: string;       // destination page for click
}

interface NotificationPanelProps {
  isOpen: boolean;
  onClose: () => void;
  onToggle: () => void;
  anomalies: any[];
  incidents: any[];
  onNavigate: (page: string) => void;
}

function sevColor(sev: string): string {
  const m: Record<string, string> = {
    CRITICAL: 'var(--color-critical)',
    HIGH:     'var(--color-warning)',
    MEDIUM:   'var(--color-severity-medium)',
    LOW:      'var(--color-success)',
  };
  return m[sev] || 'var(--color-info)';
}

function relTime(iso?: string): string {
  if (!iso) return '';
  const diff = Math.floor((Date.now() - new Date(iso).getTime()) / 1000);
  if (diff < 60)   return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

export const NotificationPanel: React.FC<NotificationPanelProps> = ({
  isOpen, onClose, onToggle, anomalies, incidents, onNavigate,
}) => {
  const panelRef  = useRef<HTMLDivElement>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);

  // Build notification items from real data
  const items: NotifItem[] = [
    ...incidents.filter(i => i.status === 'OPEN').slice(0, 6).map(i => ({
      id: `inc-${i.id}`,
      title: i.title,
      meta: `${relTime(i.created_at)} · ${i.severity} · Incident`,
      color: sevColor(i.severity),
      unread: true,
      page: 'alerts',
    })),
    ...anomalies.filter(a => a.status === 'OPEN').slice(0, 8).map(a => ({
      id: `anom-${a.id}`,
      title: a.title,
      meta: `${relTime(a.created_at)} · ${a.severity} · Anomaly`,
      color: sevColor(a.severity),
      unread: a.status === 'OPEN',
      page: 'alerts',
    })),
  ];

  const totalCount = items.length;
  const unreadCount = items.filter(i => i.unread).length;

  // Close on Escape
  const handleKeyDown = useCallback((e: KeyboardEvent) => {
    if (e.key === 'Escape' && isOpen) onClose();
  }, [isOpen, onClose]);

  useEffect(() => {
    document.addEventListener('keydown', handleKeyDown);
    return () => document.removeEventListener('keydown', handleKeyDown);
  }, [handleKeyDown]);

  return (
    <div className="notif-popover-wrapper">
      {/* Bell button */}
      <button
        ref={buttonRef}
        className="notif-badge-btn"
        onClick={onToggle}
        title="Notifications"
        aria-label={`Notifications${unreadCount > 0 ? ` — ${unreadCount} unread` : ''}`}
        aria-expanded={isOpen}
        aria-haspopup="true"
      >
        <Icons.Bell size={17} />
        {unreadCount > 0 && (
          <span className="notif-count-badge">
            {unreadCount > 99 ? '99+' : unreadCount}
          </span>
        )}
      </button>

      {/* Click-outside backdrop */}
      {isOpen && (
        <div
          className="notif-backdrop"
          onClick={onClose}
          aria-hidden="true"
        />
      )}

      {/* Popover panel */}
      {isOpen && (
        <div
          ref={panelRef}
          className="notif-panel"
          role="dialog"
          aria-label="Notifications"
          aria-modal="false"
        >
          {/* Header */}
          <div className="notif-panel-header">
            <div>
              <span className="notif-panel-title">Notifications</span>
              {unreadCount > 0 && (
                <span style={{
                  marginLeft: '8px',
                  fontSize: '11px',
                  color: 'var(--color-text-muted)',
                }}>
                  {unreadCount} unread
                </span>
              )}
            </div>
            <button
              className="notif-panel-close"
              onClick={onClose}
              title="Close"
              aria-label="Close notifications"
            >
              <Icons.X size={15} />
            </button>
          </div>

          {/* Body */}
          <div className="notif-panel-body">
            {items.length === 0 ? (
              <div className="notif-empty">
                <div style={{ marginBottom: '6px', opacity: 0.5 }}>
                  <Icons.Bell size={28} color="var(--color-text-muted)" />
                </div>
                No active alerts or incidents.
              </div>
            ) : (
              items.map(item => (
                <button
                  key={item.id}
                  className={`notif-item${item.unread ? ' unread' : ''}`}
                  onClick={() => { onNavigate(item.page || 'alerts'); onClose(); }}
                >
                  <div
                    className="notif-dot"
                    style={{ backgroundColor: item.color }}
                  />
                  <div className="notif-content">
                    <div className="notif-title">{item.title}</div>
                    <div className="notif-meta">{item.meta}</div>
                  </div>
                </button>
              ))
            )}
          </div>

          {/* Footer */}
          {totalCount > 0 && (
            <div className="notif-panel-footer">
              <button
                className="btn btn-ghost btn-sm"
                onClick={() => { onNavigate('alerts'); onClose(); }}
              >
                View all in Alerts &amp; Anomalies
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
