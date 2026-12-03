import { useState, useEffect } from 'react';
import { ThemeProvider } from './context/ThemeContext';
import { Header } from './components/layout/Header';
import { Sidebar, type NavPageId } from './components/layout/Sidebar';
import { OverviewView } from './views/OverviewView';
import { EventsView } from './views/EventsView';
import { AlertsView } from './views/AlertsView';
import { EndpointsView } from './views/EndpointsView';
import { FimView } from './views/FimView';
import { MalwareView } from './views/MalwareView';
import { RootkitView } from './views/RootkitView';
import { VulnerabilitiesView } from './views/VulnerabilitiesView';
import { ScaView } from './views/ScaView';
import { RulesView } from './views/RulesView';
import { SignaturesView } from './views/SignaturesView';
import { ResponseView } from './views/ResponseView';
import { NotificationsView } from './views/NotificationsView';
import { ReportsView } from './views/ReportsView';
import { HealthView } from './views/HealthView';
import { AuditView } from './views/AuditView';
import { UsersView } from './views/UsersView';
import { SettingsView } from './views/SettingsView';
import { HostInspectorModal } from './components/modals/HostInspectorModal';
import { FimDiffModal } from './components/modals/FimDiffModal';
import { LandingPage } from './views/LandingPage';

// ── Route type ───────────────────────────────────────────────────────────
type Route = 'landing' | 'dashboard';

const API_BASE = 'http://127.0.0.1:8000';
const WS_URL   = 'ws://127.0.0.1:8000/ws';

export default function App() {
  // ── Route state ──────────────────────────────────────────────────────────
  const [route, setRoute] = useState<Route>(() => {
    // If already authenticated → go straight to dashboard
    return Boolean(localStorage.getItem('hids_auth_token')) ? 'dashboard' : 'landing';
  });

  // ── Auth state ──────────────────────────────────────────────────────────
  const [_isAuthenticated, setIsAuthenticated] = useState<boolean>(() => {
    return Boolean(localStorage.getItem('hids_auth_token'));
  });
  const [authToken, setAuthToken] = useState<string>(() =>
    localStorage.getItem('hids_auth_token') || ''
  );

  // ── Navigation ───────────────────────────────────────────────────────────
  const [activePage, setActivePage] = useState<NavPageId>('overview');
  const [sidebarOpen, setSidebarOpen] = useState<boolean>(() => {
    const saved = localStorage.getItem('hids_sidebar_open');
    return saved !== null ? saved === 'true' : true;
  });

  const toggleSidebar = () => {
    setSidebarOpen(prev => {
      const next = !prev;
      localStorage.setItem('hids_sidebar_open', String(next));
      return next;
    });
  };

  // ── Real-time ────────────────────────────────────────────────────────────
  const [wsConnected, setWsConnected] = useState(false);
  const [liveFeed, setLiveFeed]       = useState<any[]>([]);

  // ── System ───────────────────────────────────────────────────────────────
  const [systemMode, setSystemMode] = useState<any>({
    deployment_mode: 'standalone',
    local_hostname:  'LOCAL',
    local_endpoint_id: 'EP-LOCAL',
    is_privileged: false,
  });
  const [collectorStatus, setCollectorStatus] = useState<any>({
    is_admin: false,
    service_status: 'RUNNING',
    events_collected_count: 0,
    security_channel: { status: 'UNKNOWN' },
  });
  const [actingRole, setActingRole] = useState<'admin' | 'analyst'>('admin');
  const [isDryRun, setIsDryRun]     = useState(false);

  // ── Security data ────────────────────────────────────────────────────────
  const [kpis, setKpis] = useState<any>({
    total_endpoints: 1, online_endpoints: 1, offline_endpoints: 0,
    open_anomalies: 0, critical_incidents: 0, awaiting_actions: 0,
    total_threat_hashes: 0, total_windows_events: 0,
  });

  const [endpoints, setEndpoints]           = useState<any[]>([]);
  const [selectedEndpoint, setSelectedEndpoint] = useState<any | null>(null);
  const [endpointDetail, setEndpointDetail] = useState<any | null>(null);
  const [runningProcesses, setRunningProcesses] = useState<any[]>([]);
  const [anomalies, setAnomalies]           = useState<any[]>([]);
  const [incidents, setIncidents]           = useState<any[]>([]);
  const [fimRecords, setFimRecords]         = useState<any[]>([]);
  const [activeDiff, setActiveDiff]         = useState<{ path: string; diff: string } | null>(null);
  const [scaData, setScaData]               = useState<any>({ score: 0, total: 0, passed: 0, failed: 0, checks: [] });
  const [scaScanning, setScaScanning]       = useState(false);
  const [softwareList, setSoftwareList]     = useState<any[]>([]);
  const [vulnerabilities, setVulnerabilities] = useState<any[]>([]);
  const [softwareScanning, setSoftwareScanning] = useState(false);
  const [rootkitData, setRootkitData]       = useState<any>({ hidden_processes: [], audited_drivers: [], vulnerable_drivers_detected: [] });
  const [rootkitScanning, setRootkitScanning] = useState(false);
  const [actions, setActions]               = useState<any[]>([]);
  const [threatHashes, setThreatHashes]     = useState<any[]>([]);
  const [yaraRules, setYaraRules]           = useState<any[]>([]);
  const [auditLogs, setAuditLogs]           = useState<any[]>([]);
  const [windowsLogs, setWindowsLogs]       = useState<any[]>([]);
  const [logFilterChannel, setLogFilterChannel] = useState<string>('All');

  // ── Auth header helper ───────────────────────────────────────────────────
  const authHeaders = (): Record<string, string> => {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (authToken) headers['Authorization'] = `Bearer ${authToken}`;
    return headers;
  };

  // ── Login ────────────────────────────────────────────────────────────────
  const handleLogin = async (username: string, password: string): Promise<string | null> => {
    try {
      const form = new URLSearchParams();
      form.append('username', username);
      form.append('password', password);
      const res = await fetch(`${API_BASE}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: form.toString(),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        return err.detail || 'Login failed';
      }
      const data = await res.json();
      const token = data.access_token || '';
      localStorage.setItem('hids_auth_token', token);
      setAuthToken(token);
      setIsAuthenticated(true);
      if (data.user_role) setActingRole(data.user_role === 'admin' ? 'admin' : 'analyst');
      setRoute('dashboard'); // ← navigate to dashboard after login
      return null;
    } catch {
      return 'Unable to connect to HIDS server';
    }
  };

  const handleLogout = () => {
    localStorage.removeItem('hids_auth_token');
    setAuthToken('');
    setIsAuthenticated(false);
    setRoute('landing'); // ← back to landing on logout
  };

  // ── Data fetching ────────────────────────────────────────────────────────
  const fetchData = async () => {
    try {
      const [kpiRes, epRes, anomRes, incRes, fimRes, actRes, hashRes, yarRes, modeRes, collRes] = await Promise.all([
        fetch(`${API_BASE}/api/overview/kpis`).then(r => r.json()).catch(() => ({})),
        fetch(`${API_BASE}/api/endpoints`).then(r => r.json()).catch(() => []),
        fetch(`${API_BASE}/api/anomalies`).then(r => r.json()).catch(() => []),
        fetch(`${API_BASE}/api/incidents`).then(r => r.json()).catch(() => []),
        fetch(`${API_BASE}/api/fim`).then(r => r.json()).catch(() => []),
        fetch(`${API_BASE}/api/response/actions`).then(r => r.json()).catch(() => []),
        fetch(`${API_BASE}/api/threat-intel/hashes`).then(r => r.json()).catch(() => []),
        fetch(`${API_BASE}/api/threat-intel/yara`).then(r => r.json()).catch(() => []),
        fetch(`${API_BASE}/api/system/mode`).then(r => r.json()).catch(() => null),
        fetch(`${API_BASE}/api/system/collector-status`).then(r => r.json()).catch(() => null),
      ]);
      if (kpiRes && typeof kpiRes === 'object') setKpis(kpiRes);
      if (Array.isArray(epRes))   setEndpoints(epRes);
      if (Array.isArray(anomRes)) setAnomalies(anomRes);
      if (Array.isArray(incRes))  setIncidents(incRes);
      if (Array.isArray(fimRes))  setFimRecords(fimRes);
      if (Array.isArray(actRes))  setActions(actRes);
      if (Array.isArray(hashRes)) setThreatHashes(hashRes);
      if (Array.isArray(yarRes))  setYaraRules(yarRes);
      if (modeRes)  setSystemMode(modeRes);
      if (collRes)  setCollectorStatus(collRes);
    } catch (e) { console.error('Fetch error:', e); }
  };

  const fetchLogs = async (channel?: string) => {
    try {
      const url = channel && channel !== 'All'
        ? `${API_BASE}/api/events/windows?channel=${channel}`
        : `${API_BASE}/api/events/windows`;
      const res = await fetch(url).then(r => r.json()).catch(() => []);
      setWindowsLogs(Array.isArray(res) ? res : []);
    } catch (e) { console.error('Logs error:', e); }
  };

  const fetchSca       = async () => { try { const r = await fetch(`${API_BASE}/api/sca/compliance`).then(r=>r.json()).catch(()=>({})); setScaData(r); } catch {} };
  const fetchInventory = async () => { try { const [s,c] = await Promise.all([fetch(`${API_BASE}/api/inventory/software`).then(r=>r.json()).catch(()=>[]),fetch(`${API_BASE}/api/sca/vulnerabilities`).then(r=>r.json()).catch(()=>[])]); setSoftwareList(Array.isArray(s)?s:[]); setVulnerabilities(Array.isArray(c)?c:[]); } catch {} };
  const fetchRootkit   = async () => { setRootkitScanning(true); try { const r = await fetch(`${API_BASE}/api/sca/rootkit`).then(r=>r.json()).catch(()=>({})); setRootkitData(r); } finally { setRootkitScanning(false); } };
  const fetchAudit     = async () => { try { const r = await fetch(`${API_BASE}/api/audit?limit=100`).then(r=>r.json()).catch(()=>({items:[]})); setAuditLogs(Array.isArray(r) ? r : (r.items || [])); } catch {} };

  useEffect(() => {
    fetchData(); fetchLogs(); fetchSca(); fetchInventory(); fetchRootkit(); fetchAudit();
    const interval = setInterval(fetchData, 8000);
    return () => clearInterval(interval);
  }, []);

  // WebSocket
  useEffect(() => {
    let ws: WebSocket;
    const connect = () => {
      ws = new WebSocket(WS_URL);
      ws.onopen  = () => setWsConnected(true);
      ws.onclose = () => { setWsConnected(false); setTimeout(connect, 3000); };
      ws.onmessage = (evt) => {
        try {
          const msg = JSON.parse(evt.data);
          setLiveFeed(prev => [msg, ...prev.slice(0, 49)]);
          if (['anomaly_alert','incident_alert','fim_event','active_response'].includes(msg.event)) fetchData();
        } catch {}
      };
    };
    connect();
    return () => ws?.close();
  }, []);

  // ── Bug Fix #4: Response commands — use correct field names ─────────────
  const handleDecision = async (actionId: number, decision: 'APPROVED' | 'CANCELLED') => {
    try {
      const res = await fetch(`${API_BASE}/api/response/actions/${actionId}/decide`, {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify({
          decision,
          decided_by:    actingRole === 'admin' ? 'SOC_DIRECTOR' : 'TIER1_ANALYST',
          approver_role: actingRole,   // ✅ FIXED: was acting_role
          is_dry_run:    isDryRun,     // ✅ FIXED: was isDryRun
        }),
      });
      const data = await res.json();
      if (!res.ok) alert(`Authorization Failure (${res.status}): ${data.detail || JSON.stringify(data)}`);
      else alert(`Action ${decision}: ${data.message || 'Updated successfully'}`);
      fetchData(); fetchAudit();
    } catch (e) { alert(`Error: ${e}`); }
  };

  const handleDispatchCommand = async (endpointId: string, cmdType: string, params: any = {}) => {
    try {
      const res = await fetch(`${API_BASE}/api/response/execute-command`, {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify({
          endpoint_id:  endpointId,
          command_type: cmdType,
          parameters:   params,
          user_role:    actingRole,   // ✅ FIXED: was acting_role
          is_dry_run:   isDryRun,     // ✅ FIXED: was isDryRun
        }),
      });
      const data = await res.json();
      if (!res.ok) alert(`Blocked (${res.status}): ${data.detail || JSON.stringify(data)}`);
      else alert(`[${cmdType}] ${data.output || data.error || data.status || 'Executed'}`);
      fetchData(); fetchAudit();
    } catch (e) { alert(`Dispatch error: ${e}`); }
  };

  // ── Bug Fix #5: Hash check — use POST not GET ────────────────────────────
  const handleCheckHash = async (hash: string) => {
    try {
      const res = await fetch(`${API_BASE}/api/threat-intel/check-hash`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sha256_hash: hash.trim().toLowerCase() }),
      });
      return await res.json();
    } catch { return { matched: false }; }
  };

  const handleAcknowledgeAnomaly = async (id: number) => {
    await fetch(`${API_BASE}/api/anomalies/${id}/status`, { method:'POST', headers:{ 'Content-Type':'application/json' }, body: JSON.stringify({ status:'ACKNOWLEDGED' }) });
    fetchData();
  };
  const handleResolveAnomaly = async (id: number) => {
    await fetch(`${API_BASE}/api/anomalies/${id}/status`, { method:'POST', headers:{ 'Content-Type':'application/json' }, body: JSON.stringify({ status:'RESOLVED' }) });
    fetchData();
  };

  const handleInspectEndpoint = async (ep: any) => {
    setSelectedEndpoint(ep);
    try { const r = await fetch(`${API_BASE}/api/endpoints/${ep.id}`).then(r=>r.json()); setEndpointDetail(r); } catch {}
  };

  const handleRefreshProcesses = async (epId: string) => {
    try {
      const r = await fetch(`${API_BASE}/api/response/execute-command`, {
        method:'POST', headers:authHeaders(),
        body: JSON.stringify({ endpoint_id: epId, command_type:'LIST_PROCESSES', user_role: actingRole, is_dry_run: false }),
      }).then(r=>r.json());
      if (r.output) { try { setRunningProcesses(JSON.parse(r.output)); } catch { setRunningProcesses([]); } }
    } catch {}
  };

  const handleOpenFimDiff = async (fimId: number, path: string) => {
    try { const r = await fetch(`${API_BASE}/api/fim/${fimId}/diff`).then(r=>r.json()); setActiveDiff({ path, diff: r.diff }); } catch {}
  };
  const handleRestoreFim   = async (fimId: number) => {
    if (!confirm('Restore this file from baseline backup?')) return;
    try { const r = await fetch(`${API_BASE}/api/fim/${fimId}/restore`,{ method:'POST' }).then(r=>r.json()); alert(r.message); fetchData(); } catch (e) { alert(`Restore failed: ${e}`); }
  };
  const handleQuarantineFim = async (fimId: number) => {
    if (!confirm('Move file to quarantine sandbox?')) return;
    try { const r = await fetch(`${API_BASE}/api/fim/${fimId}/quarantine`,{ method:'POST' }).then(r=>r.json()); alert(r.message); fetchData(); } catch (e) { alert(`Quarantine failed: ${e}`); }
  };

  const handleRunScaScan = async () => {
    setScaScanning(true);
    try { const r = await fetch(`${API_BASE}/api/sca/scan`,{ method:'POST' }).then(r=>r.json()); setScaData(r); alert(`SCA: ${r.passed_count??r.passed}/${r.total_checks??r.total} passed (${r.score_percent??r.score}%)`); } catch (e) { alert(`SCA failed: ${e}`); } finally { setScaScanning(false); }
  };
  const handleScanSoftware = async () => {
    setSoftwareScanning(true);
    try { const r = await fetch(`${API_BASE}/api/inventory/scan`,{ method:'POST' }).then(r=>r.json()); await fetch(`${API_BASE}/api/sca/vulnerabilities/correlate`,{ method:'POST' }); alert(`Found ${r.count} packages.`); fetchInventory(); } catch (e) { alert(`Scan failed: ${e}`); } finally { setSoftwareScanning(false); }
  };
  const handleExportBundle = async () => {
    try { const r = await fetch(`${API_BASE}/api/threat-intel/bundle/export`,{ method:'POST' }).then(r=>r.json()); alert(`Bundle: ${r.signatures_count} sigs • ${r.checksum?.slice(0,16)}…`); return r; } catch (e) { alert(`Export failed: ${e}`); return null; }
  };
  const handleImportBundle = async (bundleJson: string) => {
    try {
      const parsed = JSON.parse(bundleJson);
      const res = await fetch(`${API_BASE}/api/threat-intel/bundle/import`, { method:'POST', headers:{ 'Content-Type':'application/json' }, body: JSON.stringify(parsed) });
      const data = await res.json();
      if (!res.ok) { alert(`Rejected: ${data.detail || 'Checksum error'}`); return false; }
      alert(`Loaded! ${data.signatures_loaded} signatures.`); fetchData(); return true;
    } catch (e) { alert(`Parse error: ${e}`); return false; }
  };

  const navigate = (page: NavPageId) => {
    setActivePage(page);
    if (page === 'events')          fetchLogs();
    if (page === 'sca')             fetchSca();
    if (page === 'vulnerabilities') fetchInventory();
    if (page === 'rootkit')         fetchRootkit();
    if (page === 'audit')           fetchAudit();
  };

  // ── Render: Route gate ───────────────────────────────────────────────────
  if (route === 'landing') {
    return (
      <ThemeProvider>
        <LandingPage onLogin={handleLogin} />
      </ThemeProvider>
    );
  }

  // ── Render: Main app ─────────────────────────────────────────────────────
  return (
    <ThemeProvider>
      <div className="app-layout">
        <Sidebar
          activePage={activePage}
          onSelectPage={navigate}
          isOpen={sidebarOpen}
          onToggle={toggleSidebar}
          onCloseMobile={() => { setSidebarOpen(false); localStorage.setItem('hids_sidebar_open','false'); }}
          onSignOut={handleLogout}
        />

        <div className="main-content">
          <Header
            wsConnected={wsConnected}
            systemMode={systemMode}
            collectorStatus={collectorStatus}
            kpis={kpis}
            sidebarOpen={sidebarOpen}
            onToggleSidebar={toggleSidebar}
            currentPage={activePage}
            anomalies={anomalies}
            incidents={incidents}
            endpoints={endpoints}
            auditLogs={auditLogs}
            onNavigate={navigate}
            onSignOut={handleLogout}
          />

          <main className="content-body">
            {activePage === 'overview'        && <OverviewView kpis={kpis} endpoints={endpoints} incidents={incidents} anomalies={anomalies} liveFeed={liveFeed} actions={actions} fimRecords={fimRecords} onNavigate={navigate} onInspectEndpoint={handleInspectEndpoint} />}
            {activePage === 'events'          && <EventsView logs={windowsLogs} filterChannel={logFilterChannel} onFilterChange={ch=>{ setLogFilterChannel(ch); fetchLogs(ch); }} onRefresh={()=>fetchLogs(logFilterChannel)} />}
            {activePage === 'alerts'          && <AlertsView incidents={incidents} anomalies={anomalies} onAcknowledgeAnomaly={handleAcknowledgeAnomaly} onResolveAnomaly={handleResolveAnomaly} onRefresh={fetchData} />}
            {activePage === 'endpoints'       && <EndpointsView endpoints={endpoints} onRefresh={fetchData} onInspect={handleInspectEndpoint} onToggleIsolation={ep=>handleDispatchCommand(ep.id, ep.is_isolated ? 'UNISOLATE_ENDPOINT' : 'ISOLATE_ENDPOINT')} />}
            {activePage === 'fim'             && <FimView fimRecords={fimRecords} onRefresh={fetchData} onOpenDiff={handleOpenFimDiff} onRestore={handleRestoreFim} onQuarantine={handleQuarantineFim} />}
            {activePage === 'malware'         && <MalwareView threatHashes={threatHashes} yaraRules={yaraRules} onSyncMalware={async()=>{ await fetch(`${API_BASE}/api/threat-intel/sync`,{method:'POST'}); alert('MalwareBazaar sync done.'); fetchData(); }} onCheckHash={handleCheckHash} />}
            {activePage === 'rootkit'         && <RootkitView rootkitData={rootkitData} scanning={rootkitScanning} onRefresh={fetchRootkit} />}
            {activePage === 'vulnerabilities' && <VulnerabilitiesView softwareList={softwareList} vulnerabilities={vulnerabilities} scanning={softwareScanning} onScanSoftware={handleScanSoftware} onRefresh={fetchInventory} />}
            {activePage === 'sca'             && <ScaView scaData={scaData} scanning={scaScanning} onRunScan={handleRunScaScan} onRefresh={fetchSca} />}
            {activePage === 'rules'           && <RulesView />}
            {activePage === 'signatures'      && <SignaturesView onExportBundle={handleExportBundle} onImportBundle={handleImportBundle} />}
            {activePage === 'response'        && <ResponseView actions={actions} endpoints={endpoints} actingRole={actingRole} isDryRun={isDryRun} onRoleChange={setActingRole} onDryRunToggle={()=>setIsDryRun(!isDryRun)} onHandleDecision={handleDecision} onDispatchCommand={handleDispatchCommand} onRefresh={fetchData} />}
            {activePage === 'notifications'   && <NotificationsView apiBase={API_BASE} />}
            {activePage === 'reports'         && <ReportsView scaData={scaData} auditLogs={auditLogs} endpoints={endpoints} />}
            {activePage === 'health'          && <HealthView systemMode={systemMode} collectorStatus={collectorStatus} onRefresh={fetchData} />}
            {activePage === 'audit'           && <AuditView auditLogs={auditLogs} onRefresh={fetchAudit} />}
            {activePage === 'users'           && <UsersView actingRole={actingRole} onRoleChange={setActingRole} />}
            {activePage === 'settings'        && <SettingsView systemMode={systemMode} collectorStatus={collectorStatus} apiBase={API_BASE} />}
          </main>
        </div>

        {/* Modals */}
        {selectedEndpoint && endpointDetail && (
          <HostInspectorModal
            endpoint={selectedEndpoint}
            detail={endpointDetail}
            processes={runningProcesses}
            onClose={() => setSelectedEndpoint(null)}
            onRefreshProcesses={handleRefreshProcesses}
            onKillProcess={(epId, pid) => handleDispatchCommand(epId, 'KILL_PROCESS', { pid })}
            onLockEndpoint={epId => handleDispatchCommand(epId, 'LOCK_ENDPOINT')}
            onBeep={epId => handleDispatchCommand(epId, 'AUDIBLE_BEEP')}
          />
        )}
        <FimDiffModal diffData={activeDiff} onClose={() => setActiveDiff(null)} />
      </div>
    </ThemeProvider>
  );
}
