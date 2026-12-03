/**
 * SENTINEL.HIDS — Landing Page v3
 * - Blue accent (#3B82F6 / #60A5FA) instead of green
 * - Dual theme: dark obsidian + proper white light theme
 * - Theme toggle button top-right
 * - No scroll gap (canvas is absolute inside page, not fixed)
 * - Mixed alignment — not everything centered
 * - All cards have rounded corners (border-radius: 16px+)
 * - Full headline: "Enterprise Host-Based Intrusion Detection"
 *   sub: "Real-time Threat Detection & Active Incident Response"
 * - Extra sections: Compliance, Tech Stack, Testimonial/Stats
 */
import React, { useEffect, useRef, useState } from 'react';
import { Icons } from '../components/common/Icons';
import { useTheme } from '../context/ThemeContext';

interface LandingPageProps {
  onLogin: (username: string, password: string) => Promise<string | null>;
}

// ── Tiny inline SVGs ──────────────────────────────────────────────────────────
const IcArrow = () => (
  <svg width={15} height={15} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2.5} strokeLinecap="round" strokeLinejoin="round">
    <line x1="5" y1="12" x2="19" y2="12" /><polyline points="12 5 19 12 12 19" />
  </svg>
);
const IcRadio = ({ size = 12, color = 'currentColor' }: { size?: number; color?: string }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth={2} strokeLinecap="round" strokeLinejoin="round">
    <circle cx="12" cy="12" r="2" />
    <path d="M16.24 7.76a6 6 0 0 1 0 8.49m-8.48-.01a6 6 0 0 1 0-8.49" />
  </svg>
);
const IcCpu = ({ size = 18, color = 'currentColor' }: { size?: number; color?: string }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth={2} strokeLinecap="round" strokeLinejoin="round">
    <rect x="4" y="4" width="16" height="16" rx="2" /><rect x="9" y="9" width="6" height="6" />
    <line x1="9" y1="1" x2="9" y2="4" /><line x1="15" y1="1" x2="15" y2="4" />
    <line x1="9" y1="20" x2="9" y2="23" /><line x1="15" y1="20" x2="15" y2="23" />
    <line x1="20" y1="9" x2="23" y2="9" /><line x1="20" y1="14" x2="23" y2="14" />
    <line x1="1" y1="9" x2="4" y2="9" /><line x1="1" y1="14" x2="4" y2="14" />
  </svg>
);
const IcLock = ({ size = 18, color = 'currentColor' }: { size?: number; color?: string }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth={2} strokeLinecap="round" strokeLinejoin="round">
    <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
    <path d="M7 11V7a5 5 0 0 1 10 0v4" />
  </svg>
);
const IcCheckCircle = ({ size = 18, color = 'currentColor' }: { size?: number; color?: string }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth={2} strokeLinecap="round" strokeLinejoin="round">
    <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" /><polyline points="22 4 12 14.01 9 11.01" />
  </svg>
);
const IcServer = ({ size = 18, color = 'currentColor' }: { size?: number; color?: string }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth={2} strokeLinecap="round" strokeLinejoin="round">
    <rect x="2" y="2" width="20" height="8" rx="2" ry="2" /><rect x="2" y="14" width="20" height="8" rx="2" ry="2" />
    <line x1="6" y1="6" x2="6.01" y2="6" /><line x1="6" y1="18" x2="6.01" y2="18" />
  </svg>
);
const IcSpinner = () => (
  <svg width={15} height={15} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2.5} strokeLinecap="round">
    <path d="M21 12a9 9 0 1 1-6.219-8.56" style={{ transformOrigin: 'center', animation: 'spinIcon 0.75s linear infinite' }} />
  </svg>
);

// ── Feature data ───────────────────────────────────────────────────────────────
const FEATURES = [
  { Icon: Icons.FileCheck,    title: 'File Integrity Monitoring',   tag: 'SHA-256',   desc: 'Cryptographic baseline tracking of system files. Detects any modification with 1-click line-by-line diff and instant restoration.' },
  { Icon: Icons.Crosshair,    title: 'Malware & YARA Detection',    tag: 'YARA',      desc: 'In-memory YARA signature scanning synchronized with MalwareBazaar abuse.ch threat intelligence database.' },
  { Icon: Icons.Activity,     title: 'Behavioral Anomaly Engine',   tag: 'Z-SCORE',   desc: 'Gaussian Z-Score statistical analysis monitoring CPU, RAM, network sockets, and process count deviations in real time.' },
  { Icon: IcCpu,              title: 'Rootkit Detection',           tag: 'BYOVD',     desc: 'Kernel driver auditing against 420+ known BYOVD malicious signatures. Hidden process cross-validation via psutil & tasklist.' },
  { Icon: Icons.Zap,          title: 'Active Incident Response',    tag: 'TPR',       desc: 'Two-person rule containment with RBAC enforcement and dry-run simulation before live execution.' },
  { Icon: IcCheckCircle,      title: 'CIS Benchmark Compliance',    tag: 'CIS v3.0',  desc: 'Automated SCA scoring against CIS Microsoft Windows 11 Enterprise Benchmark v3.0 with remediation guides.' },
  { Icon: Icons.Bell,         title: 'Real-Time Telemetry Feed',    tag: 'WebSocket', desc: 'Sub-second WebSocket event streaming from endpoint agents delivering live process, FIM, and network events.' },
  { Icon: Icons.History,      title: 'Immutable Audit Trail',       tag: 'AUDIT',     desc: 'Every operator action timestamped and logged. Non-repudiable chain of custody for all containment decisions.' },
];

const WORKFLOW = [
  { n: '01', title: 'System Baseline',     desc: 'Establish SHA-256 hashes, CIS scores, and statistical behavioral baselines across all monitored Windows endpoints.' },
  { n: '02', title: 'Real-time Auditing',  desc: 'Collect Windows events, FIM changes, process telemetry, and kernel driver states via the in-process local collector.' },
  { n: '03', title: 'Anomaly Correlation', desc: 'Run Gaussian Z-Score analysis and multi-signal rule correlation to surface real threats above baseline noise.' },
  { n: '04', title: 'Active Response',     desc: 'Authorize containment via two-person rule — isolate hosts, kill processes, restore files, all fully audited.' },
];

const CIS_CONTROLS = [
  { id: '1.1', title: 'UAC Approval Mode', status: 'PASS' },
  { id: '1.3', title: 'Audit Policy Logging', status: 'PASS' },
  { id: '1.6', title: 'RDP Network Auth', status: 'PASS' },
  { id: '2.1', title: 'Firewall Enforcement', status: 'PASS' },
  { id: '3.4', title: 'SMB Signing Required', status: 'WARN' },
  { id: '4.2', title: 'PowerShell Logging', status: 'PASS' },
];

// ── Theme colors factory ───────────────────────────────────────────────────────
const getTheme = (isDark: boolean) => ({
  bg:        isDark ? '#0A0B10' : '#F4F5F8',
  bg2:       isDark ? '#0E1017' : '#FFFFFF',
  bg3:       isDark ? '#131620' : '#F8FAFC',
  surface:   isDark ? '#131620' : '#FFFFFF',
  surface2:  isDark ? '#1A1E2B' : '#F1F5F9',
  border:    isDark ? 'rgba(255,255,255,0.08)' : 'rgba(0,0,0,0.08)',
  text:      isDark ? '#FFFFFF' : '#0F172A',
  text2:     isDark ? '#CBD5E1' : '#475569',
  muted:     isDark ? '#64748B' : '#94A3B8',
  accent:    '#2563EB',
  accentBg:  isDark ? 'rgba(37,99,235,0.14)' : 'rgba(37,99,235,0.08)',
  accentBdr: isDark ? 'rgba(37,99,235,0.35)' : 'rgba(37,99,235,0.22)',
  navBg:     isDark ? 'rgba(10,11,16,0.92)' : 'rgba(255,255,255,0.94)',
  shadow:    isDark ? '0 24px 60px rgba(0,0,0,0.85)' : '0 16px 40px rgba(0,0,0,0.08)',
  cardShadow:isDark ? '0 4px 24px rgba(0,0,0,0.55)' : '0 2px 12px rgba(0,0,0,0.06)',
  canvasBg:  isDark ? '#0A0B10' : '#EEF1F6',
});

export const LandingPage: React.FC<LandingPageProps> = ({ onLogin }) => {
  const { theme, toggleTheme } = useTheme();
  const isDark = theme === 'dark';
  const C = getTheme(isDark);

  const canvasRef  = useRef<HTMLCanvasElement>(null);
  const pageRef    = useRef<HTMLDivElement>(null);
  const [scrolled, setScrolled]   = useState(false);
  const [showLogin, setShowLogin] = useState(false);
  const [username, setUsername]   = useState('');
  const [password, setPassword]   = useState('');
  const [loading, setLoading]     = useState(false);
  const [error, setError]         = useState<string | null>(null);
  const [showPass, setShowPass]   = useState(false);
  const [activeTab, setActiveTab] = useState<'fim'|'yara'|'zscore'|'byovd'>('yara');
  const [chartPts, setChartPts]   = useState([3,5,4,7,6,10,9,11,8,7,5,4]);
  const [evCount, setEvCount]     = useState(124);

  useEffect(() => {
    const t = setInterval(() => {
      setChartPts(p => [...p.slice(1), Math.max(2, Math.min(13, p[p.length-1] + (Math.random()-0.4)*3))]);
      setEvCount(e => Math.max(100, e + Math.floor(Math.random()*5)-1));
    }, 2000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    const h = () => setScrolled(window.scrollY > 40);
    window.addEventListener('scroll', h);
    return () => window.removeEventListener('scroll', h);
  }, []);

  useEffect(() => {
    const h = (e: KeyboardEvent) => { if (e.key === 'Escape') closeLogin(); };
    document.addEventListener('keydown', h);
    return () => document.removeEventListener('keydown', h);
  }, []);

  // ── Canvas — absolute inside page element, not fixed ─────────────────────
  useEffect(() => {
    const canvas = canvasRef.current;
    const page   = pageRef.current;
    if (!canvas || !page) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    let raf: number;

    const setSize = () => {
      canvas.width  = page.offsetWidth;
      canvas.height = page.offsetHeight;
    };
    setSize();

    const ro = new ResizeObserver(setSize);
    ro.observe(page);

    const nodes = Array.from({ length: 40 }, () => ({
      x:  Math.random() * page.offsetWidth,
      y:  Math.random() * page.offsetHeight,
      vx: (Math.random()-0.5)*0.35,
      vy: (Math.random()-0.5)*0.35,
      r:  Math.random()*1.6+0.8,
    }));

    let angle = 0;

    const draw = () => {
      const W = canvas.width, H = canvas.height;
      ctx.clearRect(0, 0, W, H);
      ctx.fillStyle = C.canvasBg;
      ctx.fillRect(0, 0, W, H);

      // Grid
      ctx.strokeStyle = isDark ? 'rgba(255,255,255,0.018)' : 'rgba(0,0,0,0.04)';
      ctx.lineWidth = 1;
      for (let x = 0; x < W; x += 64) { ctx.beginPath(); ctx.moveTo(x,0); ctx.lineTo(x,H); ctx.stroke(); }
      for (let y = 0; y < H; y += 64) { ctx.beginPath(); ctx.moveTo(0,y); ctx.lineTo(W,y); ctx.stroke(); }

      // Radar — top-center
      const cx = W*0.78, cy = H*0.28;
      const rm = Math.min(W,H)*0.22;
      [1,0.7,0.42].forEach((f,i) => {
        ctx.beginPath();
        ctx.arc(cx, cy, rm*f, 0, Math.PI*2);
        ctx.strokeStyle = isDark ? `rgba(129,140,248,${0.04+i*0.02})` : `rgba(30,30,46,${0.05+i*0.02})`;
        ctx.lineWidth = 1; ctx.stroke();
      });
      angle += 0.009;
      const g = ctx.createLinearGradient(cx, cy, cx+Math.cos(angle)*rm, cy+Math.sin(angle)*rm);
      g.addColorStop(0, isDark ? 'rgba(129,140,248,0)' : 'rgba(30,30,46,0)');
      g.addColorStop(1, isDark ? 'rgba(129,140,248,0.14)' : 'rgba(30,30,46,0.08)');
      ctx.beginPath(); ctx.moveTo(cx,cy); ctx.arc(cx,cy,rm,angle-0.5,angle); ctx.closePath();
      ctx.fillStyle = g; ctx.fill();
      ctx.beginPath(); ctx.moveTo(cx,cy);
      ctx.lineTo(cx+Math.cos(angle)*rm, cy+Math.sin(angle)*rm);
      ctx.strokeStyle = isDark ? 'rgba(129,140,248,0.35)' : 'rgba(30,30,46,0.2)';
      ctx.lineWidth = 1.5;
      ctx.shadowColor = isDark ? '#818CF8' : '#1e1e2e';
      ctx.shadowBlur = 5;
      ctx.stroke(); ctx.shadowBlur = 0;

      // Nodes
      nodes.forEach((n, i) => {
        n.x += n.vx; n.y += n.vy;
        if (n.x < 0 || n.x > W) n.vx *= -1;
        if (n.y < 0 || n.y > H) n.vy *= -1;
        ctx.beginPath(); ctx.arc(n.x, n.y, n.r, 0, Math.PI*2);
        ctx.fillStyle = isDark ? 'rgba(129,140,248,0.55)' : 'rgba(30,30,46,0.3)';
        ctx.fill();
        for (let j = i+1; j < nodes.length; j++) {
          const o = nodes[j];
          const d = Math.hypot(n.x-o.x, n.y-o.y);
          if (d < 120) {
            ctx.beginPath(); ctx.moveTo(n.x,n.y); ctx.lineTo(o.x,o.y);
            ctx.strokeStyle = isDark ? `rgba(129,140,248,${0.1-d/1400})` : `rgba(30,30,46,${0.06-d/1600})`;
            ctx.lineWidth = 0.7; ctx.stroke();
          }
        }
      });
      raf = requestAnimationFrame(draw);
    };
    draw();
    return () => { cancelAnimationFrame(raf); ro.disconnect(); };
  }, [isDark]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!username.trim() || !password) return;
    setLoading(true); setError(null);
    const err = await onLogin(username.trim(), password);
    if (err) { setError(err); setLoading(false); }
  };
  const closeLogin = () => {
    if (loading) return;
    setShowLogin(false); setError(null); setUsername(''); setPassword(''); setShowPass(false);
  };

  const mkPath = (pts: number[]) => {
    const W = 520, H = 100, max = 14;
    return pts.map((p,i) => `${i===0?'M':'L'} ${(i/(pts.length-1))*W} ${H-(p/max)*H}`).join(' ');
  };

  // ── Shared style helpers ─────────────────────────────────────────────────
  const card = (extra: React.CSSProperties = {}): React.CSSProperties => ({
    background: C.surface,
    border: `1px solid ${C.border}`,
    borderRadius: '16px',
    boxShadow: C.cardShadow,
    transition: 'transform 0.2s ease, box-shadow 0.2s ease',
    ...extra,
  });

  const pill = (color: string): React.CSSProperties => ({
    display: 'inline-flex', alignItems: 'center', gap: '4px',
    padding: '2px 9px', borderRadius: '999px',
    background: `${color}18`, border: `1px solid ${color}35`,
    color, fontSize: '10px', fontWeight: 700, letterSpacing: '0.05em',
    fontFamily: 'monospace',
  });

  return (
    <>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=Sora:wght@600;700;800&family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap');
        *, *::before, *::after { box-sizing: border-box; margin:0; padding:0; }
        @keyframes fadeUp   { from { opacity:0; transform:translateY(22px) } to { opacity:1; transform:translateY(0) } }
        @keyframes fadeIn   { from { opacity:0 } to { opacity:1 } }
        @keyframes spinIcon { to { transform:rotate(360deg) } }
        @keyframes popIn    { from { opacity:0; transform:scale(0.94) translateY(12px) } to { opacity:1; transform:scale(1) translateY(0) } }
        @keyframes shimmer  { 0%,100% { opacity:1 } 50% { opacity:0.7 } }
        @keyframes glow     { 0%,100% { box-shadow:0 0 12px rgba(96,165,250,0.25) } 50% { box-shadow:0 0 24px rgba(96,165,250,0.5) } }
        .f1 { animation: fadeUp 0.8s ease 0.05s both }
        .f2 { animation: fadeUp 0.8s ease 0.18s both }
        .f3 { animation: fadeUp 0.8s ease 0.3s both }
        .f4 { animation: fadeUp 0.85s ease 0.44s both }
        .f5 { animation: fadeUp 0.9s ease 0.58s both }
        .hovcard:hover { transform:translateY(-3px) !important; box-shadow: 0 8px 32px rgba(96,165,250,0.12) !important; }
        .navlink { text-decoration:none; font-size:0.875rem; font-weight:500; transition:color 0.15s }
        .tab-btn { display:flex; align-items:center; gap:8px; padding:6px 10px; border-radius:10px; font-size:0.75rem; font-weight:500; cursor:pointer; border:1px solid transparent; text-align:left; width:100%; transition:all 0.15s }
        .spinner-path { transform-origin:center; animation:spinIcon 0.75s linear infinite }
        a { color: inherit; }
      `}</style>

      {/* Outer wrapper — sets the page background and contains canvas */}
      <div ref={pageRef} className="landing-page" style={{ position: 'relative', minHeight: '100vh', backgroundColor: C.bg, color: C.text, fontFamily: "'Inter',sans-serif", overflowX: 'hidden', transition: 'background-color 0.3s, color 0.3s' }}>

        {/* Canvas — absolute, fills entire page height (no gap) */}
        <canvas ref={canvasRef} style={{ position: 'absolute', top: 0, left: 0, width: '100%', height: '100%', pointerEvents: 'none', zIndex: 0, display: 'block' }} />

        {/* All content above canvas */}
        <div style={{ position: 'relative', zIndex: 1 }}>

          {/* ── NAVBAR ─────────────────────────────────────────────────────── */}
          <header style={{ position: 'sticky', top: 0, zIndex: 100, backdropFilter: 'blur(18px)', WebkitBackdropFilter: 'blur(18px)', backgroundColor: scrolled ? C.navBg : 'transparent', borderBottom: scrolled ? `1px solid ${C.border}` : '1px solid transparent', transition: 'all 0.25s ease' }}>
            <div style={{ maxWidth: '1280px', margin: '0 auto', padding: '1rem 2rem', display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '20px' }}>
              {/* Brand — top-left, larger */}
              <div style={{ display: 'flex', alignItems: 'center', gap: '12px', flexShrink: 0 }}>
                <div style={{ padding: '10px', borderRadius: '12px', background: isDark ? 'rgba(129,140,248,0.1)' : 'rgba(30,30,46,0.07)', border: `1px solid ${C.accentBdr}` }}>
                  <Icons.Shield size={22} color={isDark ? '#818CF8' : '#1e1e2e'} />
                </div>
                <span style={{ fontSize: '1.35rem', fontWeight: 900, letterSpacing: '0.05em', color: C.text, fontFamily: "'Sora',sans-serif" }}>
                  SENTINEL<span style={{ color: isDark ? '#818CF8' : '#1e1e2e' }}>.HIDS</span>
                </span>
              </div>

              {/* Nav links — with glow on hover */}
              <nav style={{ display: 'flex', gap: '2rem' }}>
                {['Features','Workflow','Compliance','Tech Stack'].map(l => (
                  <a key={l} className="navlink" href={`#${l.toLowerCase().replace(' ','-')}`}
                    style={{ color: C.text2, textDecoration: 'none', fontSize: '0.9rem', fontWeight: 500, transition: 'all 0.2s', padding: '4px 2px', borderRadius: '4px' }}
                    onMouseEnter={e => {
                      const el = e.currentTarget as HTMLElement;
                      el.style.color = isDark ? '#C7D2FE' : '#1e1e2e';
                      el.style.textShadow = isDark ? '0 0 12px rgba(129,140,248,0.7), 0 0 24px rgba(129,140,248,0.4)' : '0 0 8px rgba(30,30,46,0.3)';
                    }}
                    onMouseLeave={e => {
                      const el = e.currentTarget as HTMLElement;
                      el.style.color = C.text2;
                      el.style.textShadow = 'none';
                    }}
                  >{l}</a>
                ))}
              </nav>

              {/* Right controls */}
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexShrink: 0 }}>
                <button onClick={toggleTheme}
                  title={isDark ? 'Switch to light mode' : 'Switch to dark mode'}
                  aria-label="Toggle theme"
                  style={{ width: '38px', height: '38px', borderRadius: '10px', border: `1px solid ${C.border}`, background: C.surface2, cursor: 'pointer', display: 'flex', alignItems: 'center', justifyContent: 'center', color: C.text2, transition: 'all 0.15s' }}
                  onMouseEnter={e => { (e.currentTarget as HTMLElement).style.borderColor = isDark ? 'rgba(129,140,248,0.5)' : 'rgba(30,30,46,0.3)'; }}
                  onMouseLeave={e => { (e.currentTarget as HTMLElement).style.borderColor = C.border; }}
                >
                  {isDark ? <Icons.Sun size={16} color={C.text2} /> : <Icons.Moon size={16} color={C.text2} />}
                </button>
                <button onClick={() => setShowLogin(true)}
                  style={{ display: 'inline-flex', alignItems: 'center', gap: '7px', background: isDark ? '#818CF8' : '#1e1e2e', color: '#fff', padding: '9px 20px', borderRadius: '10px', fontWeight: 700, fontSize: '0.9rem', border: 'none', cursor: 'pointer', boxShadow: isDark ? '0 0 20px rgba(129,140,248,0.35)' : '0 2px 12px rgba(0,0,0,0.3)', transition: 'all 0.2s' }}
                  onMouseEnter={e => { (e.currentTarget as HTMLElement).style.transform = 'translateY(-1px)'; (e.currentTarget as HTMLElement).style.boxShadow = isDark ? '0 0 28px rgba(129,140,248,0.5)' : '0 4px 20px rgba(0,0,0,0.4)'; }}
                  onMouseLeave={e => { (e.currentTarget as HTMLElement).style.transform = 'none'; (e.currentTarget as HTMLElement).style.boxShadow = isDark ? '0 0 20px rgba(129,140,248,0.35)' : '0 2px 12px rgba(0,0,0,0.3)'; }}
                >
                  Launch Dashboard <IcArrow />
                </button>
              </div>
            </div>
          </header>

          {/* ── HERO ─────────────────────────────────────────────────────────── */}
          <section style={{ padding: '5rem 2rem 4rem' }}>
            <div style={{ maxWidth: '1280px', margin: '0 auto' }}>

              {/* Left hero text — full width, left-aligned, larger */}
              <div style={{ maxWidth: '760px', marginBottom: '4rem' }}>
                <div className="f1" style={{ display: 'inline-flex', alignItems: 'center', gap: '8px', padding: '5px 16px', borderRadius: '999px', background: isDark ? 'rgba(129,140,248,0.08)' : 'rgba(30,30,46,0.06)', border: `1px solid ${isDark ? 'rgba(129,140,248,0.22)' : 'rgba(30,30,46,0.14)'}`, fontSize: '0.78rem', color: isDark ? '#C7D2FE' : '#1e1e2e', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.07em', marginBottom: '1.75rem' }}>
                  <span style={{ width: 7, height: 7, borderRadius: '50%', background: isDark ? '#818CF8' : '#1e1e2e', display: 'inline-block', boxShadow: isDark ? '0 0 6px #818CF8' : 'none' }} />
                  Windows Endpoint Defense Engine
                </div>

                <h1 className="f2" style={{ fontSize: 'clamp(2.8rem,5.5vw,4.2rem)', fontWeight: 900, lineHeight: 1.06, color: C.text, fontFamily: "'Sora',sans-serif", letterSpacing: '-0.035em', marginBottom: '1.1rem' }}>
                  Enterprise<br />
                  Host-Based<br />
                  <span style={{ color: isDark ? '#818CF8' : '#1e1e2e', textShadow: isDark ? '0 0 32px rgba(129,140,248,0.4)' : 'none' }}>
                    Intrusion Detection
                  </span>
                </h1>

                <p className="f3" style={{ fontSize: '1.15rem', color: C.text, lineHeight: 1.55, marginBottom: '0.4rem', fontWeight: 650 }}>
                  Real-time Threat Detection &amp; Active Incident Response
                </p>
                <p className="f3" style={{ fontSize: '1rem', color: C.text2, lineHeight: 1.7, marginBottom: '2.2rem', maxWidth: '620px' }}>
                  Behavioral anomaly correlation, YARA scanning, rootkit auditing, and two-person containment — engineered exclusively for local Windows endpoints.
                </p>

                <div className="f4" style={{ display: 'flex', gap: '12px', flexWrap: 'wrap', marginBottom: '2.2rem' }}>
                  <button onClick={() => setShowLogin(true)}
                    style={{ display: 'inline-flex', alignItems: 'center', gap: '8px', background: isDark ? '#818CF8' : '#1e1e2e', color: '#fff', padding: '13px 28px', borderRadius: '12px', fontWeight: 700, fontSize: '1rem', border: 'none', cursor: 'pointer', boxShadow: isDark ? '0 0 28px rgba(129,140,248,0.45)' : '0 4px 20px rgba(0,0,0,0.35)', transition: 'all 0.2s' }}
                    onMouseEnter={e => { (e.currentTarget as HTMLElement).style.transform = 'translateY(-2px)'; (e.currentTarget as HTMLElement).style.boxShadow = isDark ? '0 0 40px rgba(129,140,248,0.6)' : '0 8px 28px rgba(0,0,0,0.45)'; }}
                    onMouseLeave={e => { (e.currentTarget as HTMLElement).style.transform = 'none'; (e.currentTarget as HTMLElement).style.boxShadow = isDark ? '0 0 28px rgba(129,140,248,0.45)' : '0 4px 20px rgba(0,0,0,0.35)'; }}
                  >
                    <Icons.Shield size={18} /> Launch Dashboard
                  </button>
                  <a href="#features"
                    style={{ display: 'inline-flex', alignItems: 'center', gap: '8px', background: C.surface2, color: C.text, padding: '13px 24px', borderRadius: '12px', fontWeight: 600, fontSize: '1rem', textDecoration: 'none', border: `1px solid ${C.border}`, transition: 'all 0.2s' }}
                    onMouseEnter={e => { (e.currentTarget as HTMLElement).style.borderColor = isDark ? 'rgba(129,140,248,0.4)' : 'rgba(30,30,46,0.3)'; }}
                    onMouseLeave={e => { (e.currentTarget as HTMLElement).style.borderColor = C.border; }}
                  >
                    Explore Features <IcArrow />
                  </a>
                </div>

                {/* Stats row — left aligned, not centered */}
                <div className="f4" style={{ display: 'flex', gap: '12px', flexWrap: 'wrap' }}>
                  {[
                    { val: '420+', label: 'Driver Sigs' },
                    { val: '94.2%', label: 'CIS Score' },
                    { val: '0', label: 'Cloud Deps' },
                    { val: 'mTLS', label: 'Transport' },
                  ].map((s,i) => (
                    <div key={i} style={{ background: C.surface, border: `1px solid ${C.border}`, borderRadius: '14px', padding: '10px 20px', textAlign: 'center', boxShadow: C.cardShadow, transition: 'all 0.2s' }}
                      onMouseEnter={e => { (e.currentTarget as HTMLElement).style.borderColor = isDark ? 'rgba(129,140,248,0.35)' : 'rgba(30,30,46,0.25)'; (e.currentTarget as HTMLElement).style.transform = 'translateY(-2px)'; }}
                      onMouseLeave={e => { (e.currentTarget as HTMLElement).style.borderColor = C.border; (e.currentTarget as HTMLElement).style.transform = 'none'; }}
                    >
                      <div style={{ fontSize: '1.3rem', fontWeight: 800, color: isDark ? '#818CF8' : '#1e1e2e', fontFamily: "'Sora',sans-serif" }}>{s.val}</div>
                      <div style={{ fontSize: '0.7rem', color: C.muted, textTransform: 'uppercase', letterSpacing: '0.06em', marginTop: '2px' }}>{s.label}</div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Dashboard mockup — full width below hero text */}
              <div className="f5">
                <div style={{ background: C.surface, border: `1px solid ${C.border}`, borderRadius: '18px', overflow: 'hidden', boxShadow: C.shadow }}>
                  {/* Browser chrome */}
                  <div style={{ background: isDark ? '#090D14' : '#E8EDF5', padding: '10px 16px', borderBottom: `1px solid ${C.border}`, display: 'flex', alignItems: 'center', gap: '10px' }}>
                    {['#EF4444','#F59E0B','#10B981'].map((c,i) => <div key={i} style={{ width:11, height:11, borderRadius:'50%', background:c, opacity:0.85 }} />)}
                    <span style={{ fontSize: '0.72rem', color: C.muted, marginLeft: '10px', fontFamily: 'monospace' }}>127.0.0.1:5173 — SENTINEL.HIDS Dashboard</span>
                    <div style={{ marginLeft: 'auto', display: 'flex', gap: '6px' }}>
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: '4px', padding: '2px 10px', borderRadius: '999px', background: isDark ? 'rgba(129,140,248,0.1)' : 'rgba(30,30,46,0.07)', border: `1px solid ${isDark ? 'rgba(129,140,248,0.25)' : 'rgba(30,30,46,0.15)'}`, color: isDark ? '#C7D2FE' : '#1e1e2e', fontSize: '10px', fontWeight: 700 }}>
                        <IcRadio size={10} color={isDark ? '#C7D2FE' : '#1e1e2e'} /> {evCount} ev/s
                      </span>
                      <span style={{ display: 'inline-flex', padding: '2px 10px', borderRadius: '999px', background: 'rgba(251,191,36,0.1)', border: '1px solid rgba(251,191,36,0.3)', color: '#FBBF24', fontSize: '10px', fontWeight: 700 }}>
                        TWO-PERSON RBAC
                      </span>
                    </div>
                  </div>

                  {/* Dashboard top bar */}
                  <div style={{ background: isDark ? '#0A0E15' : '#F0F4F8', borderBottom: `1px solid ${C.border}`, padding: '6px 14px', display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: '0.7rem' }}>
                    <span style={{ color: C.muted, fontWeight: 500 }}>KUYOSA · STANDALONE</span>
                    <div style={{ display: 'flex', gap: '5px' }}>
                      {[{v:'26',l:'INC',c:'#F87171'},{v:'261',l:'ALERTS',c:'#FBBF24'},{v:'1',l:'HOSTS',c:C.muted}].map((b,i) => (
                        <span key={i} style={{ padding: '2px 8px', borderRadius: '999px', background: `${b.c}14`, border: `1px solid ${b.c}30`, color: b.c, fontSize: '0.68rem', fontWeight: 700 }}>{b.v} {b.l}</span>
                      ))}
                    </div>
                  </div>

                  {/* Full-width dashboard body */}
                  <div style={{ display: 'grid', gridTemplateColumns: '200px 1fr', minHeight: '480px' }}>
                    {/* Sidebar */}
                    <div style={{ background: isDark ? '#07090E' : '#F7F9FC', borderRight: `1px solid ${C.border}`, padding: '12px 10px', display: 'flex', flexDirection: 'column', gap: '3px' }}>
                      {[
                        { id:'fim',    label:'File Integrity',   Icon: Icons.FileCheck },
                        { id:'yara',   label:'Malware & YARA',   Icon: Icons.Crosshair },
                        { id:'zscore', label:'Z-Score Engine',   Icon: Icons.Activity },
                        { id:'byovd',  label:'Rootkit Audit',    Icon: IcCpu },
                      ].map(item => {
                        const active = activeTab === item.id;
                        return (
                          <button key={item.id}
                            onClick={() => setActiveTab(item.id as any)}
                            style={{ display: 'flex', alignItems: 'center', gap: '8px', padding: '7px 10px', borderRadius: '10px', fontSize: '0.8rem', fontWeight: 500, cursor: 'pointer', border: `1px solid ${active ? (isDark ? 'rgba(129,140,248,0.25)' : 'rgba(30,30,46,0.15)') : 'transparent'}`, background: active ? (isDark ? 'rgba(129,140,248,0.08)' : 'rgba(30,30,46,0.06)') : 'transparent', color: active ? (isDark ? '#C7D2FE' : '#1e1e2e') : C.muted, textAlign: 'left', width: '100%', transition: 'all 0.15s' }}>
                            <item.Icon size={14} color={active ? (isDark ? '#818CF8' : '#1e1e2e') : C.muted} /> {item.label}
                          </button>
                        );
                      })}
                      <div style={{ marginTop: 'auto', paddingTop: '12px', borderTop: `1px solid ${C.border}` }}>
                        <div style={{ fontSize: '0.62rem', color: C.muted, marginBottom: '4px', textTransform: 'uppercase', letterSpacing: '0.05em' }}>CIS Score</div>
                        <div style={{ fontSize: '1.3rem', fontWeight: 800, color: '#34D399', fontFamily: "'Sora',sans-serif" }}>94.2%</div>
                        <div style={{ fontSize: '0.6rem', color: C.muted }}>89/94 passed</div>
                      </div>
                    </div>

                    {/* Main panel */}
                    <div style={{ padding: '14px', display: 'flex', flexDirection: 'column', gap: '10px', background: isDark ? '#0D1117' : '#F7F9FC' }}>
                      {/* Page title */}
                      <div>
                        <div style={{ fontSize: '1.2rem', fontWeight: 700, color: C.text, fontFamily: "'Sora',sans-serif" }}>Overview</div>
                        <div style={{ fontSize: '0.72rem', color: C.muted }}>Real-time endpoint telemetry, anomaly correlation, and threat detection posture</div>
                      </div>

                      {/* KPI cards */}
                      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(5,1fr)', gap: '8px' }}>
                        {[
                          {l:'Total Events', v:'56',  c:C.text},
                          {l:'Active Anomalies', v:'261', c:'#FBBF24'},
                          {l:'Critical Incidents', v:'25', c:'#F87171'},
                          {l:'Endpoints Online', v:'1/1', c:'#34D399'},
                          {l:'Threat Signatures', v:'2', c:C.muted},
                        ].map((k,i) => (
                          <div key={i} style={{ background: C.surface2, borderRadius: '12px', padding: '10px 12px', border: `1px solid ${C.border}` }}>
                            <div style={{ fontSize: '0.62rem', color: C.muted, marginBottom: '5px' }}>{k.l}</div>
                            <div style={{ fontSize: '1.1rem', fontWeight: 800, color: k.c, fontFamily: "'Sora',sans-serif" }}>{k.v}</div>
                          </div>
                        ))}
                      </div>

                      {/* Chart + donut */}
                      <div style={{ display: 'grid', gridTemplateColumns: '1.65fr 1fr', gap: '8px', flex: 1 }}>
                        <div style={{ background: C.surface, borderRadius: '14px', padding: '12px', border: `1px solid ${C.border}` }}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
                            <div>
                              <div style={{ fontSize: '0.75rem', fontWeight: 600, color: C.text }}>Security Event Volume Over Time</div>
                              <div style={{ fontSize: '0.6rem', color: C.muted }}>Event ingestion velocity</div>
                            </div>
                            <div style={{ display: 'flex', gap: '3px' }}>
                              {['1H','6H','24H','7D'].map((t,i) => (
                                <span key={i} style={{ fontSize: '0.58rem', padding: '2px 6px', borderRadius: '4px', background: i===2 ? (isDark ? '#818CF8' : '#1e1e2e') : 'transparent', color: i===2 ? '#fff' : C.muted, border: `1px solid ${i===2 ? (isDark ? '#818CF8' : '#1e1e2e') : C.border}` }}>{t}</span>
                              ))}
                            </div>
                          </div>
                          <svg viewBox="0 0 520 95" width="100%" height="85px">
                            <defs>
                              <linearGradient id="cg2" x1="0" y1="0" x2="0" y2="1">
                                <stop offset="0%" stopColor={isDark ? '#818CF8' : '#1e1e2e'} stopOpacity="0.22" />
                                <stop offset="100%" stopColor={isDark ? '#818CF8' : '#1e1e2e'} stopOpacity="0.02" />
                              </linearGradient>
                            </defs>
                            {[0,3,6,9,12].map((v,i) => (
                              <line key={i} x1="0" y1={95-(v/14)*95} x2="520" y2={95-(v/14)*95} stroke={isDark ? 'rgba(255,255,255,0.04)' : 'rgba(0,0,0,0.05)'} strokeWidth="1" strokeDasharray="3 3" />
                            ))}
                            <path d={mkPath(chartPts)+' L 520 95 L 0 95 Z'} fill="url(#cg2)" />
                            <path d={mkPath(chartPts)} fill="none" stroke={isDark ? '#818CF8' : '#1e1e2e'} strokeWidth="2"
                              style={{ filter: `drop-shadow(0 0 5px ${isDark ? 'rgba(129,140,248,0.65)' : 'rgba(30,30,46,0.4)'})` }} />
                            {['00:00','12:00','21:00'].map((t,i) => (
                              <text key={i} x={i*260} y="95" fill={C.muted} fontSize="7" fontFamily="monospace" textAnchor={i===1?'middle':i===2?'end':'start'}>{t}</text>
                            ))}
                          </svg>
                        </div>

                        <div style={{ background: C.surface, borderRadius: '14px', padding: '12px', border: `1px solid ${C.border}` }}>
                          <div style={{ fontSize: '0.75rem', fontWeight: 600, color: C.text, marginBottom: '4px' }}>Alert Severity Breakdown</div>
                          <div style={{ fontSize: '0.62rem', color: C.muted, marginBottom: '10px' }}>Active incidents &amp; anomalies by level</div>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                            <svg viewBox="0 0 72 72" width="68" height="68" style={{ transform: 'rotate(-90deg)', flexShrink: 0 }}>
                              <circle cx="36" cy="36" r="26" fill="transparent" stroke={isDark ? 'rgba(255,255,255,0.06)' : 'rgba(0,0,0,0.06)'} strokeWidth="12" />
                              {[
                                {c:'#F87171',pct:0.06,off:0},
                                {c:'#FBBF24',pct:0.43,off:0.06},
                                {c:'#A78BFA',pct:0.50,off:0.49},
                                {c:isDark?'#818CF8':'#1e1e2e',pct:0.01,off:0.99},
                              ].map((s,i) => (
                                <circle key={i} cx="36" cy="36" r="26" fill="transparent"
                                  stroke={s.c} strokeWidth="12"
                                  strokeDasharray={`${s.pct*163} 163`}
                                  strokeDashoffset={`${-s.off*163}`} />
                              ))}
                            </svg>
                            <div style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: '4px', fontSize: '0.65rem' }}>
                              {[{l:'Critical',v:6,c:'#F87171'},{l:'High',v:34,c:'#FBBF24'},{l:'Medium',v:35,c:'#A78BFA'},{l:'Low',v:1,c:isDark?'#818CF8':'#1e1e2e'}].map((s,i) => (
                                <div key={i} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                                  <span style={{ display: 'flex', alignItems: 'center', gap: '5px', color: C.text2 }}>
                                    <span style={{ width:6, height:6, borderRadius:'2px', background:s.c, display:'inline-block' }} />{s.l}
                                  </span>
                                  <span style={{ color: C.text, fontWeight: 700 }}>{s.v}</span>
                                </div>
                              ))}
                            </div>
                          </div>
                        </div>
                      </div>

                      {/* Bottom row */}
                      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '8px' }}>
                        <div style={{ background: C.surface, borderRadius: '14px', padding: '12px', border: `1px solid ${C.border}` }}>
                          <div style={{ fontSize: '0.75rem', fontWeight: 600, color: C.text, marginBottom: '2px' }}>Top Alert Rules &amp; Categories</div>
                          <div style={{ fontSize: '0.6rem', color: C.muted, marginBottom: '8px' }}>Most frequent detection triggers</div>
                          {[
                            {l:'Multi-Signal Correlation',h:25,p:100,c:'#F87171'},
                            {l:'STAT-PROCESS-COUNT',h:16,p:64,c:'#FBBF24'},
                            {l:'STAT-CPU-PERCENT',h:14,p:56,c:'#A78BFA'},
                            {l:'STAT-RAM-PERCENT',h:9,p:36,c:isDark?'#818CF8':'#1e1e2e'},
                          ].map((r,i) => (
                            <div key={i} style={{ marginBottom: '6px' }}>
                              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.62rem', marginBottom: '2px' }}>
                                <span style={{ color: C.text }}>{r.l}</span>
                                <span style={{ color: C.muted }}>{r.h} hits</span>
                              </div>
                              <div style={{ height: '4px', background: isDark ? 'rgba(255,255,255,0.06)' : 'rgba(0,0,0,0.06)', borderRadius: '2px', overflow: 'hidden' }}>
                                <div style={{ width: `${r.p}%`, height: '100%', background: r.c, borderRadius: '2px' }} />
                              </div>
                            </div>
                          ))}
                        </div>

                        <div style={{ background: C.surface, borderRadius: '14px', padding: '12px', border: `1px solid ${C.border}` }}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
                            <div>
                              <div style={{ fontSize: '0.75rem', fontWeight: 600, color: C.text }}>Host Endpoint Posture</div>
                              <div style={{ fontSize: '0.6rem', color: C.muted }}>Hardware utilization &amp; containment</div>
                            </div>
                            <span style={{ fontSize: '0.62rem', color: isDark ? '#818CF8' : '#1e1e2e' }}>All Hosts →</span>
                          </div>
                          <div style={{ background: C.surface2, borderRadius: '10px', padding: '10px 12px', border: `1px solid ${C.border}`, display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                            <div>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '7px', marginBottom: '3px' }}>
                                <span style={{ fontWeight: 700, fontSize: '0.85rem', color: C.text }}>KUYOSA</span>
                                <span style={{ background: 'rgba(52,211,153,0.12)', color: '#34D399', border: '1px solid rgba(52,211,153,0.25)', padding: '1px 7px', borderRadius: '4px', fontSize: '0.65rem', fontWeight: 600 }}>ONLINE</span>
                              </div>
                              <div style={{ fontSize: '0.65rem', color: C.muted }}>127.0.0.1 · Windows</div>
                            </div>
                            <div style={{ textAlign: 'right', fontSize: '0.7rem' }}>
                              <div>CPU <span style={{ color: '#F87171', fontWeight: 700 }}>91%</span></div>
                              <div>RAM <span style={{ color: '#FBBF24', fontWeight: 700 }}>88%</span></div>
                            </div>
                            <button style={{ fontSize: '0.68rem', padding: '5px 12px', borderRadius: '8px', background: C.surface, border: `1px solid ${C.border}`, color: C.text, cursor: 'pointer' }}>Inspect</button>
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </section>

          {/* ── FEATURES BENTO ───────────────────────────────────────────────── */}
          <section id="features" style={{ padding: '5rem 1.5rem', background: isDark ? 'rgba(0,0,0,0.2)' : 'rgba(255,255,255,0.6)' }}>
            <div style={{ maxWidth: '1200px', margin: '0 auto' }}>
              {/* Left-aligned section header */}
              <div style={{ marginBottom: '2.5rem' }}>
                <div style={{ fontSize: '0.7rem', fontWeight: 700, color: C.accent, textTransform: 'uppercase', letterSpacing: '0.1em', marginBottom: '10px' }}>Core Capabilities</div>
                <h2 style={{ fontSize: 'clamp(1.8rem,3.5vw,2.4rem)', fontWeight: 800, color: C.text, fontFamily: "'Sora',sans-serif", letterSpacing: '-0.025em', maxWidth: '560px' }}>
                  8 Specialized Security Modules
                </h2>
                <p style={{ color: C.text2, marginTop: '10px', maxWidth: '480px', lineHeight: 1.65, fontSize: '0.95rem' }}>
                  Working synchronously on local Windows hosts to detect, isolate, and respond to cyber threats in real time.
                </p>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit,minmax(260px,1fr))', gap: '14px' }}>
                {FEATURES.map((f, i) => (
                  <div key={i} className="hovcard" style={{ ...card({ padding: '22px', position: 'relative', overflow: 'hidden' }) }}>
                    <div style={{ position: 'absolute', top: 0, right: 0, width: '80px', height: '80px', background: `radial-gradient(circle at top right, ${C.accentBg}, transparent 70%)`, pointerEvents: 'none' }} />
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '14px' }}>
                      <div style={{ width: 40, height: 40, borderRadius: '12px', background: C.accentBg, border: `1px solid ${C.accentBdr}`, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                        <f.Icon size={18} color={isDark ? '#818CF8' : '#1e1e2e'} />
                      </div>
                      <span style={{ display: 'inline-flex', alignItems: 'center', padding: '2px 9px', borderRadius: '999px', background: C.surface2, border: `1px solid ${C.border}`, color: C.muted, fontSize: '10px', fontWeight: 700, letterSpacing: '0.05em', fontFamily: 'monospace' }}>{f.tag}</span>
                    </div>
                    <h3 style={{ fontSize: '0.95rem', fontWeight: 700, color: C.text, marginBottom: '7px', fontFamily: "'Sora',sans-serif" }}>{f.title}</h3>
                    <p style={{ fontSize: '0.83rem', color: C.text2, lineHeight: 1.6 }}>{f.desc}</p>
                  </div>
                ))}
              </div>
            </div>
          </section>

          {/* ── WORKFLOW ────────────────────────────────────────────────────── */}
          <section id="workflow" style={{ padding: '5rem 1.5rem' }}>
            <div style={{ maxWidth: '1100px', margin: '0 auto', display: 'grid', gridTemplateColumns: '300px 1fr', gap: '4rem', alignItems: 'start' }}>
              {/* Left sticky description */}
              <div style={{ position: 'sticky', top: '80px' }}>
                <div style={{ fontSize: '0.7rem', fontWeight: 700, color: C.accent, textTransform: 'uppercase', letterSpacing: '0.1em', marginBottom: '12px' }}>How It Works</div>
                <h2 style={{ fontSize: '2rem', fontWeight: 800, color: C.text, fontFamily: "'Sora',sans-serif", letterSpacing: '-0.025em', marginBottom: '14px' }}>
                  From Baseline to Response in 4 Steps
                </h2>
                <p style={{ color: C.text2, lineHeight: 1.7, fontSize: '0.9rem' }}>
                  SENTINEL.HIDS follows a systematic security posture lifecycle — from establishing trusted system state to active containment and recovery.
                </p>
              </div>

              {/* Right steps */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
                {WORKFLOW.map((w, i) => (
                  <div key={i} className="hovcard" style={{ ...card({ padding: '24px', display: 'flex', gap: '20px', alignItems: 'flex-start' }) }}>
                    <div style={{ width: 48, height: 48, borderRadius: '50%', background: C.surface2, border: `1px solid ${C.border}`, display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0, fontSize: '1rem', fontWeight: 800, color: C.text, fontFamily: "'Sora',sans-serif" }}>
                      {i+1}
                    </div>
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '6px' }}>
                        <h3 style={{ fontSize: '1rem', fontWeight: 700, color: C.text, fontFamily: "'Sora',sans-serif" }}>{w.title}</h3>
                        <span style={{ display: 'inline-flex', padding: '1px 8px', borderRadius: '999px', background: C.surface2, border: `1px solid ${C.border}`, color: C.muted, fontSize: '9px', fontWeight: 700, letterSpacing: '0.05em', fontFamily: 'monospace' }}>{w.n}</span>
                      </div>
                      <p style={{ fontSize: '0.87rem', color: C.text2, lineHeight: 1.65 }}>{w.desc}</p>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </section>

          {/* ── CIS COMPLIANCE ───────────────────────────────────────────────── */}
          <section id="compliance" style={{ padding: '5rem 1.5rem', background: isDark ? 'rgba(0,0,0,0.2)' : 'rgba(255,255,255,0.6)' }}>
            <div style={{ maxWidth: '1100px', margin: '0 auto', display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '3rem', alignItems: 'center' }}>
              <div>
                <div style={{ fontSize: '0.7rem', fontWeight: 700, color: C.muted, textTransform: 'uppercase', letterSpacing: '0.1em', marginBottom: '12px' }}>CIS Benchmark</div>
                <h2 style={{ fontSize: '2rem', fontWeight: 800, color: C.text, fontFamily: "'Sora',sans-serif", letterSpacing: '-0.025em', marginBottom: '14px' }}>
                  Windows 11 Enterprise<br />v3.0 Compliance
                </h2>
                <p style={{ color: C.text2, lineHeight: 1.7, marginBottom: '20px', fontSize: '0.9rem' }}>
                  Automated Security Configuration Assessment scored against 94+ CIS controls. Every failed check includes a verified remediation registry path.
                </p>
                {/* Score gauge */}
                <div style={{ ...card({ padding: '20px 24px', borderRadius: '16px' }), display: 'inline-flex', alignItems: 'center', gap: '16px' }}>
                  <div style={{ position: 'relative', width: 70, height: 70 }}>
                    <svg viewBox="0 0 70 70" width="70" height="70" style={{ transform: 'rotate(-90deg)' }}>
                      <circle cx="35" cy="35" r="28" fill="transparent" stroke={isDark ? 'rgba(255,255,255,0.06)' : 'rgba(0,0,0,0.06)'} strokeWidth="8" />
                      <circle cx="35" cy="35" r="28" fill="transparent" stroke={isDark ? '#818CF8' : '#1e1e2e'} strokeWidth="8"
                        strokeDasharray={`${0.942*175.9} 175.9`} strokeDashoffset="0" style={{ transition: 'stroke-dasharray 1.2s ease' }} />
                    </svg>
                    <div style={{ position: 'absolute', inset: 0, display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '0.9rem', fontWeight: 800, color: C.text, fontFamily: "'Sora',sans-serif" }}>
                      94.2%
                    </div>
                  </div>
                  <div>
                    <div style={{ fontWeight: 700, color: C.text, fontSize: '0.9rem' }}>CIS Compliance Score</div>
                    <div style={{ color: C.muted, fontSize: '0.78rem', marginTop: '2px' }}>89 / 94 controls passed</div>
                  </div>
                </div>
              </div>

              {/* CIS control list */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                {CIS_CONTROLS.map((c, i) => (
                  <div key={i} style={{ ...card({ padding: '12px 16px', borderRadius: '14px', display: 'flex', alignItems: 'center', gap: '12px' }) }}>
                    <div style={{ width: 28, height: 28, borderRadius: '8px', background: C.surface2, border: `1px solid ${C.border}`, display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}>
                      {c.status === 'PASS'
                        ? <IcCheckCircle size={14} color={C.text2} />
                        : <Icons.AlertTriangle size={14} color={C.text2} />
                      }
                    </div>
                    <div style={{ flex: 1 }}>
                      <div style={{ fontSize: '0.82rem', fontWeight: 600, color: C.text }}>{c.title}</div>
                      <div style={{ fontSize: '0.68rem', color: C.muted, fontFamily: 'monospace' }}>CIS {c.id}</div>
                    </div>
                    <span style={{ display: 'inline-flex', padding: '2px 8px', borderRadius: '999px', background: C.surface2, border: `1px solid ${C.border}`, color: C.muted, fontSize: '10px', fontWeight: 700, letterSpacing: '0.04em' }}>{c.status}</span>
                  </div>
                ))}
              </div>
            </div>
          </section>

          {/* ── TECH STACK ───────────────────────────────────────────────────── */}
          <section id="tech-stack" style={{ padding: '4rem 1.5rem', borderTop: `1px solid ${C.border}` }}>
            <div style={{ maxWidth: '1100px', margin: '0 auto' }}>
              <div style={{ fontSize: '0.7rem', fontWeight: 700, color: C.muted, textTransform: 'uppercase', letterSpacing: '0.1em', marginBottom: '24px', textAlign: 'center' }}>
                Professional-grade technology stack — no cloud required
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '10px', justifyContent: 'center' }}>
                {[
                  'Python 3', 'FastAPI', 'React 19', 'TypeScript',
                  'SQLite WAL', 'gRPC', 'mTLS / PKI', 'YARA Engine',
                  'APScheduler', 'Vite 5', 'WebSocket', 'JWT / RBAC',
                  'MalwareBazaar', 'CIS Benchmark',
                ].map((name, i) => (
                  <div key={i} style={{
                    padding: '7px 16px', borderRadius: '999px',
                    background: C.surface2,
                    border: `1px solid ${C.border}`,
                    fontSize: '12.5px', fontWeight: 500,
                    color: C.text2,
                    fontFamily: "'Inter',sans-serif", cursor: 'default',
                    transition: 'all 0.15s ease',
                  }}
                    onMouseEnter={e => {
                      (e.currentTarget as HTMLElement).style.borderColor = isDark ? 'rgba(129,140,248,0.4)' : 'rgba(30,30,46,0.3)';
                      (e.currentTarget as HTMLElement).style.color = C.text;
                    }}
                    onMouseLeave={e => {
                      (e.currentTarget as HTMLElement).style.borderColor = C.border;
                      (e.currentTarget as HTMLElement).style.color = C.text2;
                    }}
                  >
                    {name}
                  </div>
                ))}
              </div>
            </div>
          </section>

          {/* ── ADDITIONAL INFO — Architecture & Deployment ──────────────────── */}
          <section style={{ padding: '5rem 1.5rem' }}>
            <div style={{ maxWidth: '1100px', margin: '0 auto', display: 'grid', gridTemplateColumns: 'repeat(3,1fr)', gap: '16px' }}>
              {[
                {
                  Icon: IcServer,
                  title: 'Standalone Deployment',
                  desc: 'Single-PC mode with in-process local collection. Full monitoring with zero network exposure. SQLite WAL for concurrent write performance.',
                },
                {
                  Icon: IcLock,
                  title: 'Zero-Trust Architecture',
                  desc: 'Mutual TLS (mTLS) on all gRPC agent channels. RSA 4096-bit PKI with auto-generated certs. JWT RBAC on every API endpoint.',
                },
                {
                  Icon: Icons.Server,
                  title: 'Multi-Mode Operation',
                  desc: 'Supports Standalone, Server, Hybrid, and Agent deployment modes. Central server receives gRPC streams from multiple remote endpoints.',
                },
              ].map((item, i) => (
                <div key={i} className="hovcard" style={{ ...card({ padding: '24px' }) }}>
                  <div style={{ width: 44, height: 44, borderRadius: '14px', background: C.surface2, border: `1px solid ${C.border}`, display: 'flex', alignItems: 'center', justifyContent: 'center', marginBottom: '16px' }}>
                    <item.Icon size={20} color={C.text2} />
                  </div>
                  <h3 style={{ fontSize: '1rem', fontWeight: 700, color: C.text, fontFamily: "'Sora',sans-serif", marginBottom: '8px' }}>{item.title}</h3>
                  <p style={{ fontSize: '0.85rem', color: C.text2, lineHeight: 1.65 }}>{item.desc}</p>
                </div>
              ))}
            </div>
          </section>

          {/* ── CTA ──────────────────────────────────────────────────────────── */}
          <section style={{ padding: '5rem 1.5rem', textAlign: 'center', borderTop: `1px solid ${C.border}` }}>
            <div style={{ maxWidth: '640px', margin: '0 auto' }}>
              <div style={{ ...card({ padding: '48px 40px', borderRadius: '24px' }), position: 'relative', overflow: 'hidden' }}>
                <div style={{ position: 'absolute', top: '50%', left: '50%', transform: 'translate(-50%,-50%)', width: '400px', height: '200px', background: `radial-gradient(ellipse, ${isDark ? 'rgba(96,165,250,0.07)' : 'rgba(37,99,235,0.05)'} 0%, transparent 70%)`, pointerEvents: 'none' }} />
                <h2 style={{ fontSize: 'clamp(1.6rem,3.5vw,2.2rem)', fontWeight: 800, color: C.text, fontFamily: "'Sora',sans-serif", letterSpacing: '-0.025em', marginBottom: '12px' }}>
                  Ready to secure your endpoints?
                </h2>
                <p style={{ color: C.text2, marginBottom: '28px', lineHeight: 1.7 }}>
                  No cloud. No subscriptions. Deploy SENTINEL.HIDS and get full endpoint visibility in minutes.
                </p>
                <button onClick={() => setShowLogin(true)}
                  style={{ display: 'inline-flex', alignItems: 'center', gap: '8px', background: C.accent, color: '#fff', padding: '13px 32px', borderRadius: '12px', fontWeight: 700, fontSize: '1rem', border: 'none', cursor: 'pointer', boxShadow: `0 0 28px ${isDark ? 'rgba(96,165,250,0.4)' : 'rgba(37,99,235,0.25)'}` }}>
                  <Icons.Shield size={18} /> Launch Dashboard Now
                </button>
              </div>
            </div>
          </section>

          {/* ── FOOTER ───────────────────────────────────────────────────────── */}
          <footer style={{ borderTop: `1px solid ${C.border}`, padding: '2rem 2rem', display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '12px', background: isDark ? 'rgba(0,0,0,0.3)' : 'rgba(255,255,255,0.6)' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              <Icons.Shield size={15} color={isDark ? '#818CF8' : '#1e1e2e'} />
              <span style={{ fontFamily: "'Sora',sans-serif", fontWeight: 800, fontSize: '14px', color: C.text }}>
                SENTINEL<span style={{ color: isDark ? '#818CF8' : '#1e1e2e' }}>.HIDS</span>
              </span>
              <span style={{ fontSize: '11px', color: C.muted }}>v1.0.0 Production</span>
            </div>
            <div style={{ fontSize: '12px', color: C.muted }}>
              Enterprise Host-Based Intrusion Detection · React 19 + Python · MIT License
            </div>
            <div style={{ fontSize: '12px', color: C.muted }}>
              © 2026 SENTINEL.HIDS — All rights reserved
            </div>
          </footer>

        </div>{/* end content wrapper */}
      </div>{/* end page */}

      {/* ── LOGIN MODAL ─────────────────────────────────────────────────────── */}
      {showLogin && (
        <div style={{ position: 'fixed', inset: 0, zIndex: 1000, background: 'rgba(0,0,0,0.75)', backdropFilter: 'blur(14px)', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '20px' }}
          onClick={e => { if (e.target === e.currentTarget) closeLogin(); }}>
          <div style={{ width: '100%', maxWidth: '420px', background: isDark ? 'linear-gradient(150deg,#111622,#0D1117)' : '#FFFFFF', border: `1px solid ${C.border}`, borderRadius: '20px', padding: '34px', display: 'flex', flexDirection: 'column', gap: '20px', boxShadow: C.shadow, animation: 'popIn 0.2s ease', position: 'relative' }}>
            <button onClick={closeLogin} style={{ position: 'absolute', top: 14, right: 14, background: C.surface2, border: `1px solid ${C.border}`, borderRadius: '8px', padding: '5px', cursor: 'pointer', color: C.muted, display: 'flex', alignItems: 'center' }}>
              <Icons.X size={14} color={C.muted} />
            </button>

            <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
              <div style={{ width: 40, height: 40, borderRadius: '12px', background: C.accentBg, border: `1px solid ${C.accentBdr}`, display: 'flex', alignItems: 'center', justifyContent: 'center', animation: 'glow 3s ease-in-out infinite' }}>
                <Icons.Shield size={20} color={C.accent} />
              </div>
              <div>
                <div style={{ fontFamily: "'Sora',sans-serif", fontWeight: 800, fontSize: '15px', color: C.text }}>
                  SENTINEL<span style={{ color: C.accent }}>.HIDS</span>
                </div>
                <div style={{ fontSize: '10px', color: C.muted, textTransform: 'uppercase', letterSpacing: '0.06em' }}>Secure Access Portal</div>
              </div>
            </div>

            <div>
              <div style={{ fontFamily: "'Sora',sans-serif", fontSize: '19px', fontWeight: 700, color: C.text }}>Sign in to Dashboard</div>
              <div style={{ fontSize: '12px', color: C.muted, marginTop: '4px' }}>
                Default:&nbsp;<code style={{ color: C.accent, background: C.accentBg, padding: '2px 6px', borderRadius: '4px', fontFamily: 'monospace' }}>admin / admin123</code>
              </div>
            </div>

            <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '13px' }}>
              {/* Username */}
              <div>
                <label style={{ display: 'block', fontSize: '11px', fontWeight: 600, color: C.muted, textTransform: 'uppercase', letterSpacing: '0.06em', marginBottom: '5px' }}>Username</label>
                <input type="text" placeholder="admin" value={username} onChange={e => setUsername(e.target.value)} autoFocus disabled={loading}
                  style={{ width: '100%', padding: '9px 13px', borderRadius: '10px', border: `1px solid ${C.border}`, background: C.surface2, color: C.text, fontSize: '14px', outline: 'none', fontFamily: "'Inter',sans-serif", transition: 'border-color 0.15s' }}
                  onFocus={e => e.currentTarget.style.borderColor = C.accent}
                  onBlur={e => e.currentTarget.style.borderColor = C.border} />
              </div>
              {/* Password */}
              <div>
                <label style={{ display: 'block', fontSize: '11px', fontWeight: 600, color: C.muted, textTransform: 'uppercase', letterSpacing: '0.06em', marginBottom: '5px' }}>Password</label>
                <div style={{ position: 'relative' }}>
                  <input type={showPass ? 'text' : 'password'} placeholder="••••••••" value={password} onChange={e => setPassword(e.target.value)} disabled={loading}
                    style={{ width: '100%', padding: '9px 36px 9px 13px', borderRadius: '10px', border: `1px solid ${C.border}`, background: C.surface2, color: C.text, fontSize: '14px', outline: 'none', fontFamily: "'Inter',sans-serif", transition: 'border-color 0.15s' }}
                    onFocus={e => e.currentTarget.style.borderColor = C.accent}
                    onBlur={e => e.currentTarget.style.borderColor = C.border} />
                  <button type="button" onClick={() => setShowPass(!showPass)} tabIndex={-1}
                    style={{ position: 'absolute', right: 9, top: '50%', transform: 'translateY(-50%)', background: 'none', border: 'none', cursor: 'pointer', color: C.muted }}>
                    <Icons.Eye size={14} color={C.muted} />
                  </button>
                </div>
              </div>

              {error && (
                <div style={{ padding: '9px 13px', borderRadius: '10px', background: isDark ? 'rgba(248,113,113,0.1)' : 'rgba(220,38,38,0.06)', border: '1px solid rgba(248,113,113,0.3)', color: '#F87171', fontSize: '12.5px' }}>
                  {error}
                </div>
              )}

              <button type="submit" disabled={loading || !username.trim() || !password}
                style={{ width: '100%', padding: '11px', borderRadius: '10px', border: 'none', background: C.accent, color: '#fff', fontSize: '14px', fontWeight: 700, cursor: loading || !username.trim() || !password ? 'not-allowed' : 'pointer', opacity: loading || !username.trim() || !password ? 0.5 : 1, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '8px', boxShadow: `0 0 18px ${isDark ? 'rgba(96,165,250,0.3)' : 'rgba(37,99,235,0.2)'}`, marginTop: '4px' }}>
                {loading
                  ? <><IcSpinner /> Authenticating…</>
                  : <><Icons.Shield size={15} /> Sign In to Dashboard</>
                }
              </button>
            </form>

            <div style={{ textAlign: 'center', fontSize: '11px', color: C.muted }}>
              SENTINEL.HIDS v1.0 · JWT Auth · mTLS Transport
            </div>
          </div>
        </div>
      )}
    </>
  );
};
