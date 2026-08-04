import React, { useState, useEffect, useCallback } from 'react';
import { Plus, X, Cloud, Lock, Check, Trash2, Cpu, Calendar, Terminal, RotateCw, Activity, Server } from 'lucide-react';

const API_BASE = "http://localhost:8000/api/v1";

const IntegrationsDashboard = () => {
    const [integrations, setIntegrations] = useState([]);
    const [showAdd, setShowAdd] = useState(false);
    const [pinging, setPinging] = useState({}); // { [id]: true/false }
    const [testing, setTesting] = useState(false);

    // Form states
    const type = 'vsphere';
    const [name, setName] = useState('');
    const [host, setHost] = useState('');
    const [username, setUsername] = useState('');
    const [password, setPassword] = useState('');

    const fetchIntegrations = useCallback(async () => {
        try {
            const res = await fetch(`${API_BASE}/integrations`);
            const data = await res.json();
            setIntegrations(data);
        } catch {
            console.error("Integration service unreachable");
        }
    }, []);

    const pingOne = useCallback(async (id) => {
        setPinging(prev => ({ ...prev, [id]: true }));
        try {
            const res = await fetch(`${API_BASE}/integrations/${id}/ping`);
            const data = await res.json();
            setIntegrations(prev =>
                prev.map(item => item.id === id ? { ...item, status: data.status } : item)
            );
        } catch {
            setIntegrations(prev =>
                prev.map(item => item.id === id ? { ...item, status: 'failed' } : item)
            );
        } finally {
            setPinging(prev => ({ ...prev, [id]: false }));
        }
    }, []);

    const pingAll = useCallback(async () => {
        const current = await fetch(`${API_BASE}/integrations`).then(r => r.json()).catch(() => []);
        for (const item of current) {
            pingOne(item.id);
        }
    }, [pingOne]);

    useEffect(() => {
        fetchIntegrations();
        const interval = setInterval(() => pingAll(), 60000);
        return () => clearInterval(interval);
    }, [fetchIntegrations, pingAll]);

    const handleAdd = async (e) => {
        e.preventDefault();
        setTesting(true);
        try {
            const testRes = await fetch(`${API_BASE}/integrations/vsphere/connect`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ host, username, password })
            });
            if (!testRes.ok) {
                const err = await testRes.json();
                throw new Error(err.detail || "Handshake with provider failed");
            }
            const saveRes = await fetch(`${API_BASE}/integrations`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ type, name, host, username, password, status: 'connected' })
            });
            if (saveRes.ok) {
                setShowAdd(false);
                fetchIntegrations();
                resetForm();
            }
        } catch (error) {
            alert(error.message);
        } finally {
            setTesting(false);
        }
    };

    const resetForm = () => {
        setName(''); setHost(''); setUsername(''); setPassword('');
    };

    const deleteIntegration = async (id) => {
        if (!confirm("Remove this external integration and purge credentials?")) return;
        try {
            await fetch(`${API_BASE}/integrations/${id}`, { method: 'DELETE' });
            fetchIntegrations();
        } catch {
            alert("Administrative deletion failed");
        }
    };

    const StatusBadge = ({ item }) => {
        const isUp = item.status === 'connected';
        const isChecking = pinging[item.id];
        if (isChecking) {
            return (
                <span className="status-badge" style={{ opacity: 0.7, fontSize: '0.65rem', fontWeight: '800', letterSpacing: '0.05em' }}>
                    <RotateCw size={10} className="spin" style={{ marginRight: 6 }} />
                    CHECKING...
                </span>
            );
        }
        return (
            <span className={`status-badge ${isUp ? 'status-up' : 'status-down'}`} style={{
                padding: '0.2rem 0.6rem',
                borderRadius: '4px',
                fontSize: '0.65rem',
                fontWeight: '800',
                letterSpacing: '0.05em'
            }}>
                {isUp ? 'ESTABLISHED' : 'UNREACHABLE'}
            </span>
        );
    };

    return (
        <div className="integrations-center fade-in">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '2.5rem' }}>
                <div>
                    <h3 style={{ margin: 0, fontSize: '1.25rem', fontWeight: '800', letterSpacing: '-0.02em' }}>Infrastructure Nodes</h3>
                    <p style={{ margin: '0.25rem 0 0', color: 'var(--text-muted)', fontSize: '0.85rem' }}>Management planes and virtualization controller inventory</p>
                </div>
                <div style={{ display: 'flex', gap: '0.8rem' }}>
                    <button className="btn btn-outline" onClick={pingAll} title="Re-check all connection statuses"
                        style={{ padding: '0.6rem 1.1rem', gap: '0.5rem', color: 'var(--text-primary)', background: 'rgba(255,255,255,0.03)', borderColor: 'var(--border)' }}>
                        <RotateCw size={14} /> REFRESH STATUS
                    </button>
                    <button className="btn btn-primary" onClick={() => setShowAdd(!showAdd)} style={{ padding: '0.6rem 1.2rem', fontWeight: '700' }}>
                        {showAdd ? <><X size={16} /> CANCEL</> : <><Plus size={16} /> ADD INTEGRATION</>}
                    </button>
                </div>
            </div>

            {showAdd && (
                <div className="card fade-in" style={{ marginBottom: '2rem', border: '1px solid var(--border)', background: 'rgba(15, 23, 42, 0.4)' }}>
                    <h4 style={{ marginTop: 0, marginBottom: '1.5rem', color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: '0.6rem', fontSize: '1rem', fontWeight: '700' }}>
                        <Terminal size={18} style={{ color: 'var(--primary)' }} /> Configure vSphere Provider
                    </h4>
                    <form onSubmit={handleAdd} style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: '1.5rem' }}>
                        <div className="field">
                            <label>Internal Reference</label>
                            <input value={name} onChange={e => setName(e.target.value)} placeholder="vCenter-Production-01" required />
                        </div>
                        <div className="field">
                            <label>Endpoint Address (FQDN/IP)</label>
                            <input value={host} onChange={e => setHost(e.target.value)} placeholder="vcenter.corp.internal" required />
                        </div>
                        <div className="field">
                            <label>Service Principal</label>
                            <input value={username} onChange={e => setUsername(e.target.value)} placeholder="svc-audit@vsphere.local" required />
                        </div>
                        <div className="field">
                            <label>Secure Key</label>
                            <input type="password" value={password} onChange={e => setPassword(e.target.value)} placeholder="••••••••" required />
                        </div>
                        <div style={{ gridColumn: '1 / -1', display: 'flex', justifyContent: 'flex-end', marginTop: '0.5rem' }}>
                            <button className="btn btn-primary" type="submit" disabled={testing} style={{ padding: '0.7rem 1.5rem' }}>
                                {testing ? <><div className="spinner" style={{ width: '14px', height: '14px' }} /> CONNECTING...</> : <><Check size={16} /> VERIFY & SECURE</>}
                            </button>
                        </div>
                    </form>
                </div>
            )}

            <div className="glass-panel" style={{ overflow: 'hidden', border: '1px solid var(--border)' }}>
                <table className="audit-table">
                    <thead>
                        <tr>
                            <th style={{ paddingLeft: '1.5rem' }}>Service Type</th>
                            <th>Reference ID</th>
                            <th>Endpoint</th>
                            <th>Operational Status</th>
                            <th>Telemetry Sync</th>
                            <th style={{ paddingRight: '1.5rem' }}>Operations</th>
                        </tr>
                    </thead>
                    <tbody>
                        {integrations.length > 0 ? integrations.map(item => (
                            <tr key={item.id}>
                                <td style={{ paddingLeft: '1.5rem' }}><span className="type-tag">{item.type.toUpperCase()}</span></td>
                                <td style={{ fontWeight: '700', color: 'var(--text-primary)' }}>{item.name}</td>
                                <td style={{ fontFamily: 'monospace', fontSize: '0.8rem', opacity: 0.8 }}>{item.host}</td>
                                <td><StatusBadge item={item} /></td>
                                <td style={{ fontSize: '0.8rem', color: 'var(--text-muted)', fontWeight: '500' }}>
                                    {item.last_sync ? new Date(item.last_sync).toLocaleTimeString() : 'N/A'}
                                </td>
                                <td style={{ paddingRight: '1.5rem' }}>
                                    <div style={{ display: 'flex', gap: '0.5rem' }}>
                                        <button className="btn" onClick={() => pingOne(item.id)} disabled={pinging[item.id]}
                                            title="Test connection"
                                            style={{ padding: '0.4rem 0.8rem', background: 'rgba(56, 189, 248, 0.05)', color: 'var(--primary)', border: '1px solid rgba(56, 189, 248, 0.1)', fontSize: '0.7rem', fontWeight: '700' }}>
                                            PING
                                        </button>
                                        <button className="btn" onClick={() => deleteIntegration(item.id)}
                                            style={{ padding: '0.4rem 0.8rem', background: 'rgba(239, 68, 68, 0.05)', color: 'var(--danger)', border: '1px solid rgba(239, 68, 68, 0.1)', fontSize: '0.7rem', fontWeight: '700' }}>
                                            PURGE
                                        </button>
                                    </div>
                                </td>
                            </tr>
                        )) : (
                            <tr>
                                <td colSpan="6" style={{ textAlign: 'center', padding: '5rem', color: 'var(--text-muted)' }}>
                                    No active infrastructure integrations detected.
                                </td>
                            </tr>
                        )}
                    </tbody>
                </table>
            </div>

            <style>{`
                .field label {
                    display: block;
                    font-size: 0.75rem;
                    font-weight: 600;
                    text-transform: uppercase;
                    letter-spacing: 0.05em;
                    color: var(--text-muted);
                    margin-bottom: 0.5rem;
                }
                .field input {
                    width: 100%;
                    box-sizing: border-box;
                }
                .type-tag {
                    font-size: 0.7rem;
                    font-weight: 700;
                    letter-spacing: 0.05em;
                    background: rgba(129, 140, 248, 0.1);
                    color: var(--accent);
                    padding: 0.2rem 0.5rem;
                    border-radius: 4px;
                    border: 1px solid rgba(129, 140, 248, 0.2);
                }
                .status-badge {
                    display: inline-flex;
                    align-items: center;
                }
            `}</style>
        </div>
    );
};

export default IntegrationsDashboard;
