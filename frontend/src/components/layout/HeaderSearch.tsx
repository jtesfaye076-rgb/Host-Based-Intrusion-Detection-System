import React, { useState, useRef, useEffect, useCallback } from 'react';
import { Icons } from '../common/Icons';

type NavPageId = string;

interface SearchResult {
  id: string;
  title: string;
  meta: string;
  page: NavPageId;
  group: string;
}

interface HeaderSearchProps {
  anomalies: any[];
  incidents: any[];
  endpoints: any[];
  auditLogs: any[];
  onNavigate: (page: NavPageId) => void;
}

export const HeaderSearch: React.FC<HeaderSearchProps> = ({
  anomalies, incidents, endpoints, auditLogs: _auditLogs, onNavigate,
}) => {
  const [query,   setQuery]   = useState('');
  const [open,    setOpen]    = useState(false);
  const [_focused, setFocused] = useState(false);
  const inputRef  = useRef<HTMLInputElement>(null);
  const wrapRef   = useRef<HTMLDivElement>(null);

  // Build search results from real data
  const getResults = useCallback((): SearchResult[] => {
    if (query.trim().length < 2) return [];
    const q = query.toLowerCase();
    const results: SearchResult[] = [];

    incidents
      .filter(i => (i.title || '').toLowerCase().includes(q) || (i.incident_uuid || '').toLowerCase().includes(q))
      .slice(0, 3)
      .forEach(i => results.push({
        id: `inc-${i.id}`, title: i.title,
        meta: `${i.severity} · Incident · ${i.endpoint_id || ''}`,
        page: 'alerts', group: 'Incidents',
      }));

    anomalies
      .filter(a => (a.title || '').toLowerCase().includes(q) || (a.rule_id || '').toLowerCase().includes(q))
      .slice(0, 3)
      .forEach(a => results.push({
        id: `anom-${a.id}`, title: a.title,
        meta: `${a.severity} · Anomaly · ${a.rule_id || ''}`,
        page: 'alerts', group: 'Anomalies',
      }));

    endpoints
      .filter(e => (e.hostname || '').toLowerCase().includes(q) || (e.ip_address || '').toLowerCase().includes(q))
      .slice(0, 3)
      .forEach(e => results.push({
        id: `ep-${e.id}`, title: e.hostname,
        meta: `${e.ip_address} · ${e.os_name} · ${e.status}`,
        page: 'endpoints', group: 'Hosts',
      }));

    return results;
  }, [query, incidents, anomalies, endpoints]);

  const results = getResults();

  // Close on outside click or Escape
  useEffect(() => {
    const handler = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener('mousedown', handler);
    return () => document.removeEventListener('mousedown', handler);
  }, []);

  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if (e.key === 'Escape') { setOpen(false); setQuery(''); inputRef.current?.blur(); }
    };
    document.addEventListener('keydown', handler);
    return () => document.removeEventListener('keydown', handler);
  }, []);

  const handleChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    setQuery(e.target.value);
    setOpen(e.target.value.trim().length >= 2);
  };

  const handleClear = () => {
    setQuery('');
    setOpen(false);
    inputRef.current?.focus();
  };

  const handleSelect = (page: NavPageId) => {
    onNavigate(page);
    setQuery('');
    setOpen(false);
    inputRef.current?.blur();
  };

  // Group results
  const groups: Record<string, SearchResult[]> = {};
  results.forEach(r => {
    if (!groups[r.group]) groups[r.group] = [];
    groups[r.group].push(r);
  });

  return (
    <div ref={wrapRef} className="header-search">
      <span className="header-search-icon">
        <Icons.Search size={14} />
      </span>

      <input
        ref={inputRef}
        type="text"
        className="header-search-input"
        placeholder="Search incidents, alerts, hosts…"
        value={query}
        onChange={handleChange}
        onFocus={() => { setFocused(true); if (query.trim().length >= 2) setOpen(true); }}
        onBlur={() => setFocused(false)}
        aria-label="Search"
        aria-expanded={open}
        autoComplete="off"
        spellCheck={false}
      />

      {query && (
        <button
          className="header-search-clear"
          onClick={handleClear}
          tabIndex={-1}
          aria-label="Clear search"
        >
          <Icons.X size={12} />
        </button>
      )}

      {open && (
        <div className="search-results-dropdown">
          {results.length === 0 ? (
            <div style={{ padding: '16px 14px', fontSize: '13px', color: 'var(--color-text-muted)', textAlign: 'center' }}>
              No results for "{query}"
            </div>
          ) : (
            Object.entries(groups).map(([group, items]) => (
              <div key={group}>
                <div className="search-results-group-title">{group}</div>
                {items.map(item => (
                  <button
                    key={item.id}
                    className="search-result-item"
                    onClick={() => handleSelect(item.page)}
                    onMouseDown={e => e.preventDefault()}
                  >
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div className="search-result-title">{item.title}</div>
                      <div className="search-result-meta">{item.meta}</div>
                    </div>
                    <Icons.ChevronRight size={12} color="var(--color-text-muted)" />
                  </button>
                ))}
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
};
