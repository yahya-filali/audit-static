import React, { useState, useEffect } from 'react'
import {
  BarChart3,
  Shield,
  LayoutDashboard,
  Globe,
  UserRoundSearch,
  Link2,
  Activity,
  LogOut,
  Search,
  Zap,
  Clock,
  CircleDot,
  RefreshCw,
  Key,
  Calendar
} from 'lucide-react'
import './index.css'
import ScanResults from './components/ScanResults'
import SecurityDashboard from './components/SecurityDashboard'
import HostsInventory from './components/HostsInventory'
import AgentDashboard from './components/AgentDashboard'
import IntegrationsDashboard from './components/IntegrationsDashboard'
import VaultManager from './components/VaultManager'
import SystemMaintenance from './components/SystemMaintenance'
import AuditSchedules from './components/AuditSchedules'
import Login from './components/Login'
import { useIntelligentPolling } from './hooks/useIntelligentPolling'

const API_BASE = "http://localhost:8000/api/v1"

function App() {
  const [currentView, setCurrentView] = useState('dashboard');
  const [networkPrefix, setNetworkPrefix] = useState('192.168.1.0/24');
  const [scanning, setScanning] = useState(false);
  const [user, setUser] = useState(null);
  const [authChecked, setAuthChecked] = useState(false);

  const [nmapActive, setNmapActive] = useState(false);
  const [scanMode, setScanMode] = useState('standard'); // quick, standard, deep

  // Check for existing session and detect network
  useEffect(() => {
    const token = localStorage.getItem('token');
    const storedUser = localStorage.getItem('username');
    if (token && storedUser) {
      setUser({ username: storedUser, token });
    }
    setAuthChecked(true);

    // Initial network detection
    const detectNetwork = async () => {
      try {
        const res = await fetch(`${API_BASE}/network/detect`);
        const data = await res.json();
        if (data.prefix) setNetworkPrefix(data.prefix);
        if (data.nmap_active) setNmapActive(true);
      } catch (e) {
        console.error("Initial network detection failed", e);
      }
    };
    detectNetwork();
  }, []);

  const [stats, setStats] = useState({
    hosts: 0, hostsTrend: 0,
    issues: 0, issuesTrend: 0,
    vms: 0,
    scans: 0
  });

  const handleLogout = () => {
    localStorage.removeItem('token');
    localStorage.removeItem('refresh_token');
    localStorage.removeItem('username');
    setUser(null);
  };

  // Polling intelligent
  const { startFastPolling } = useIntelligentPolling(
    async () => {
      try {
        const scansRes = await fetch(`${API_BASE}/scans?limit=50`);
        const scansData = await scansRes.json();

        if (!scansData.scans || scansData.scans.length === 0) return;

        const latestScan = scansData.scans[0];
        const prevScan = scansData.scans[1];

        // Fetch reports for trends
        const [reportLatest, reportPrev] = await Promise.all([
          fetch(`${API_BASE}/reports/security?scan_id=${latestScan.scan_id}`).then(r => r.json()),
          prevScan ? fetch(`${API_BASE}/reports/security?scan_id=${prevScan.scan_id}`).then(r => r.json()) : Promise.resolve({ issues_count: 0 })
        ]);

        // Calculate trends
        const hostsDelta = prevScan ? (latestScan.discovered_count - prevScan.discovered_count) : 0;
        const issuesDelta = prevScan ? (reportLatest.issues_count - reportPrev.issues_count) : 0;

        // Count scans in last 30 days
        const thirtyDaysAgo = new Date();
        thirtyDaysAgo.setDate(thirtyDaysAgo.getDate() - 30);
        const monthlyScans = scansData.scans.filter(s => new Date(s.started_at) > thirtyDaysAgo).length;

        setStats({
          hosts: latestScan.discovered_count,
          hostsTrend: hostsDelta,
          issues: reportLatest.issues_count,
          issuesTrend: issuesDelta,
          vms: 0,
          scans: monthlyScans
        });
      } catch (e) {
        console.error("Dashboard Analytics fetch failed", e);
      }
    },
    {
      fastInterval: 3000,
      slowInterval: 30000,
      fastDuration: 120000
    }
  );

  const startScan = async () => {
    setScanning(true);
    startFastPolling();

    try {
      await fetch(`${API_BASE}/scan/network`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          network_prefix: networkPrefix,
          scan_mode: scanMode
        })
      });
      setCurrentView('scans');
    } catch {
      alert("Scan initiation failed. Verify network connectivity.");
    } finally {
      setScanning(false);
    }
  };

  const renderContent = () => {
    switch (currentView) {
      case 'scans': return <ScanResults />;
      case 'security': return <SecurityDashboard />;
      case 'assets': return <HostsInventory />;
      case 'agents': return <AgentDashboard />;
      case 'integrations': return <IntegrationsDashboard />;
      case 'vault': return <VaultManager />;
      case 'system': return <SystemMaintenance />;
      case 'schedules': return <AuditSchedules />;
      default:
        return (
          <div className="fade-in">
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '1.5rem', marginBottom: '2.5rem' }}>
              <div className="card">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                  <div>
                    <span style={{ color: 'var(--text-muted)', fontSize: '0.8rem', fontWeight: '600', textTransform: 'uppercase', letterSpacing: '0.05em' }}>Total Active Hosts</span>
                    <div style={{ fontSize: '2.5rem', fontWeight: '700', margin: '0.5rem 0', color: 'var(--primary)' }}>{stats.hosts}</div>
                  </div>
                  <div style={{ background: 'var(--primary-glow)', padding: '0.75rem', borderRadius: '12px' }}>
                    <Globe size={20} color="var(--primary)" />
                  </div>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', color: stats.hostsTrend >= 0 ? 'var(--success)' : 'var(--danger)', fontSize: '0.85rem' }}>
                  <span>{stats.hostsTrend >= 0 ? '+' : ''}{stats.hostsTrend}</span> <span style={{ color: 'var(--text-muted)' }}>inventory delta</span>
                </div>
              </div>

              <div className="card">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                  <div>
                    <span style={{ color: 'var(--text-muted)', fontSize: '0.8rem', fontWeight: '600', textTransform: 'uppercase', letterSpacing: '0.05em' }}>Security Risks</span>
                    <div style={{ fontSize: '2.5rem', fontWeight: '700', margin: '0.5rem 0', color: 'var(--danger)' }}>{stats.issues}</div>
                  </div>
                  <div style={{ background: 'rgba(239, 68, 68, 0.1)', padding: '0.75rem', borderRadius: '12px' }}>
                    <Shield size={20} color="var(--danger)" />
                  </div>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', color: stats.issuesTrend <= 0 ? 'var(--success)' : 'var(--danger)', fontSize: '0.85rem' }}>
                  <span>{stats.issuesTrend >= 0 ? '+' : ''}{stats.issuesTrend}</span> <span style={{ color: 'var(--text-muted)' }}>threat vector change</span>
                </div>
              </div>

              <div className="card">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                  <div>
                    <span style={{ color: 'var(--text-muted)', fontSize: '0.8rem', fontWeight: '600', textTransform: 'uppercase', letterSpacing: '0.05em' }}>Audit Jobs</span>
                    <div style={{ fontSize: '2.5rem', fontWeight: '700', margin: '0.5rem 0' }}>{stats.scans}</div>
                  </div>
                  <div style={{ background: 'rgba(255, 255, 255, 0.05)', padding: '0.75rem', borderRadius: '12px' }}>
                    <Clock size={20} color="var(--text-secondary)" />
                  </div>
                </div>
                <div style={{ color: 'var(--text-muted)', fontSize: '0.85rem' }}>Total audits in last 30 days</div>
              </div>
            </div>

            <div className="card" style={{ padding: '2.5rem', textAlign: 'center', background: 'linear-gradient(135deg, rgba(56, 189, 248, 0.05) 0%, rgba(129, 140, 248, 0.05) 100%)' }}>
              <h3 style={{ fontSize: '1.5rem', marginBottom: '0.5rem' }}>Quick Actions</h3>
              <p style={{ color: 'var(--text-secondary)', marginBottom: '2rem' }}>Select a specialized module to conduct your infrastructure audit</p>
              <div style={{ display: 'flex', gap: '1rem', justifyContent: 'center' }}>
                <button className="btn btn-outline" onClick={() => setCurrentView('scans')}>
                  <BarChart3 size={16} /> View History
                </button>
                <button className="btn btn-primary" onClick={() => setCurrentView('assets')}>
                  <Globe size={16} /> Infrastructure Map
                </button>
              </div>
            </div>
          </div>
        );
    }
  };

  if (!authChecked) return null;
  if (!user) return <Login onLoginSuccess={(data) => setUser({ username: localStorage.getItem('username'), token: data.access_token })} />;

  return (
    <div className="app-container">
      {/* Professional Sidebar */}
      <aside className="sidebar">
        <div className="sidebar-brand">
          <div className="brand-icon">
            <Shield size={28} color="var(--primary)" />
          </div>
          <div className="brand-text">
            <h1>SmartAudit</h1>
            <span>Brain Node v2.0</span>
          </div>
        </div>

        <nav className="sidebar-nav">
          {[
            { id: 'dashboard', label: 'Dashboard', icon: <LayoutDashboard size={20} /> },
            { id: 'assets', label: 'Infrastructure', icon: <Globe size={20} /> },
            { id: 'agents', label: 'Survey Agents', icon: <UserRoundSearch size={20} /> },
            { id: 'integrations', label: 'Integrations', icon: <Link2 size={20} /> },
            { id: 'vault', label: 'Credentials Vault', icon: <Key size={20} /> },
            { id: 'security', label: 'Security Hub', icon: <Shield size={20} /> },
            { id: 'scans', label: 'Audit History', icon: <Clock size={20} /> },
            { id: 'schedules', label: 'Recurring Audits', icon: <Calendar size={20} /> },
            { id: 'system', label: 'System Maintenance', icon: <RefreshCw size={20} /> },
          ].map((item) => (
            <button
              key={item.id}
              className={`nav-item ${currentView === item.id ? 'active' : ''}`}
              onClick={() => setCurrentView(item.id)}
            >
              {item.icon}
              <span>{item.label}</span>
            </button>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div className="user-profile">
            <div className="avatar">{user.username.charAt(0).toUpperCase()}</div>
            <div className="user-info">
              <span className="name">{user.username}</span>
              <span className="role">Administrator</span>
            </div>
          </div>
          <button className="logout-btn" onClick={handleLogout} title="Sign Out">
            <LogOut size={18} />
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <main className="main-content">
        <header className="main-header">
          <div>
            <h2 style={{ fontSize: '1.5rem', margin: 0 }}>
              {currentView.charAt(0).toUpperCase() + currentView.slice(1)} Overview
            </h2>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginTop: '0.5rem' }}>
              <CircleDot size={8} fill="var(--success)" color="var(--success)" />
              <p style={{ margin: 0, color: 'var(--text-secondary)', fontSize: '0.85rem' }}>System Operational</p>
              {nmapActive && (
                <div style={{
                  marginLeft: '0.5rem',
                  padding: '0.1rem 0.5rem',
                  background: 'rgba(56, 189, 248, 0.1)',
                  border: '1px solid rgba(56, 189, 248, 0.2)',
                  borderRadius: '10px',
                  fontSize: '0.65rem',
                  color: 'var(--primary)',
                  fontWeight: '700',
                  letterSpacing: '0.05em'
                }}>
                  NMAP ENGINE ACTIVE
                </div>
              )}
            </div>
          </div>

          <div style={{ display: 'flex', gap: '1rem', alignItems: 'center' }}>
            <div style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
              <Search size={16} color="var(--text-muted)" style={{ position: 'absolute', left: '1rem', top: '50%', transform: 'translateY(-50%)', zIndex: 1 }} />
              <input
                type="text"
                value={networkPrefix}
                onChange={(e) => setNetworkPrefix(e.target.value)}
                placeholder="Target: 192.168.1.0/24"
                style={{ width: '220px', paddingLeft: '2.5rem' }}
              />
            </div>

            <select
              value={scanMode}
              onChange={(e) => setScanMode(e.target.value)}
              className="glass-panel"
              style={{ padding: '0.6rem 1rem', minWidth: '220px', color: 'var(--text-primary)', outline: 'none' }}
            >
              <option value="baseline">Baseline Discovery</option>
              <option value="comprehensive">Comprehensive Enumeration</option>
              <option value="authenticated">Authenticated Inspection</option>
              <option value="expansion">Audit Expansion</option>
            </select>

            <button
              className="btn btn-outline"
              onClick={async () => {
                try {
                  const res = await fetch(`${API_BASE}/network/detect`);
                  const data = await res.json();
                  if (data.full_cidr) setNetworkPrefix(data.full_cidr);
                } catch (e) { console.error(e); }
              }}
              style={{ padding: '0.8rem', minWidth: 'auto' }}
              title="Detect local network"
            >
              <RefreshCw size={16} />
            </button>
            <button className="btn btn-primary" onClick={startScan} disabled={scanning} style={{ minWidth: '140px' }}>
              {scanning ? <div className="spinner" style={{ width: '14px', height: '14px', borderTopColor: '#000' }} /> : <><Zap size={16} fill="currentColor" /> Run Scan</>}
            </button>
          </div>
        </header>


        <section className="fade-in">
          {renderContent()}
        </section>
      </main>
    </div>
  )
}

export default App
