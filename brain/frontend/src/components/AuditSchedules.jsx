import React, { useState, useEffect } from 'react';
import { Clock, Calendar, Plus, Trash2, Power, PowerOff, Shield, Activity, Mail } from 'lucide-react';

const API_BASE = "http://localhost:8000/api/v1";

const AuditSchedules = () => {
    const [schedules, setSchedules] = useState([]);
    const [loading, setLoading] = useState(true);
    const [showCreate, setShowCreate] = useState(false);

    // Form state
    const [formData, setFormData] = useState({
        name: 'Weekly Security Baseline',
        network_prefix: '192.168.1.0/24',
        scan_mode: 'baseline',
        interval_type: 'weekly',
        interval_value: 1,
        hour: 2,
        minute: 0,
        email_recipients: ''
    });

    useEffect(() => {
        fetchSchedules();
    }, []);

    const fetchSchedules = async () => {
        setLoading(true);
        try {
            const res = await fetch(`${API_BASE}/schedules`);
            const data = await res.json();
            setSchedules(data);
        } catch {
            console.error("Scheduler retrieval failed");
        } finally {
            setLoading(false);
        }
    };

    const createSchedule = async (e) => {
        e.preventDefault();
        try {
            const res = await fetch(`${API_BASE}/schedules`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(formData)
            });
            if (res.ok) {
                setShowCreate(false);
                fetchSchedules();
            }
        } catch {
            alert("Failed to create schedule");
        }
    };

    const toggleSchedule = async (id) => {
        try {
            const res = await fetch(`${API_BASE}/schedules/${id}/toggle`, { method: 'POST' });
            if (res.ok) fetchSchedules();
        } catch {
            alert("Toggle failed");
        }
    };

    const deleteSchedule = async (id) => {
        if (!confirm("Permanently delete this automated schedule?")) return;
        try {
            const res = await fetch(`${API_BASE}/schedules/${id}`, { method: 'DELETE' });
            if (res.ok) fetchSchedules();
        } catch {
            alert("Deletion failed");
        }
    };

    return (
        <div className="scheduler-view fade-in">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '2.5rem' }}>
                <div>
                    <h3 style={{ margin: 0, fontSize: '1.25rem', color: 'var(--text-primary)' }}>Recurring Audit Orchestrator</h3>
                    <p style={{ margin: '0.25rem 0 0', color: 'var(--text-muted)', fontSize: '0.85rem' }}>Configure automated, hands-off infrastructure surveys</p>
                </div>
                <button className="btn btn-primary" onClick={() => setShowCreate(!showCreate)}>
                    <Plus size={16} /> {showCreate ? "Cancel Setup" : "New Schedule"}
                </button>
            </div>

            {showCreate && (
                <div className="card" style={{ marginBottom: '2.5rem', border: '1px solid var(--primary-glow)' }}>
                    <h4 style={{ marginTop: 0, marginBottom: '1.5rem', color: 'var(--primary)', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                        <Shield size={18} /> Configure Automated Workflow
                    </h4>
                    <form onSubmit={createSchedule} style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1.5rem' }}>
                        <div className="form-group">
                            <label>Internal Policy Name</label>
                            <input type="text" value={formData.name} onChange={e => setFormData({ ...formData, name: e.target.value })} placeholder="e.g. Daily Compliance Sync" required />
                        </div>
                        <div className="form-group">
                            <label>Target Scope (CIDR)</label>
                            <input type="text" value={formData.network_prefix} onChange={e => setFormData({ ...formData, network_prefix: e.target.value })} placeholder="10.0.0.0/24" required />
                        </div>
                        <div className="form-group">
                            <label>Audit Intensity</label>
                            <select value={formData.scan_mode} onChange={e => setFormData({ ...formData, scan_mode: e.target.value })}>
                                <option value="baseline">Baseline Discovery</option>
                                <option value="comprehensive">Comprehensive Enumeration</option>
                                <option value="authenticated">Authenticated Inspection</option>
                            </select>
                        </div>
                        <div className="form-group">
                            <label>Cadence</label>
                            <div style={{ display: 'flex', gap: '0.5rem' }}>
                                <select style={{ flex: 1 }} value={formData.interval_type} onChange={e => setFormData({ ...formData, interval_type: e.target.value })}>
                                    <option value="daily">Daily</option>
                                    <option value="weekly">Weekly</option>
                                    <option value="monthly">Monthly</option>
                                </select>
                                <input type="number" style={{ width: '80px' }} value={formData.interval_value} onChange={e => setFormData({ ...formData, interval_value: parseInt(e.target.value) })} min="1" />
                            </div>
                        </div>
                        <div className="form-group">
                            <label>Execution Time (UTC)</label>
                            <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
                                <input type="number" value={formData.hour} onChange={e => setFormData({ ...formData, hour: parseInt(e.target.value) })} min="0" max="23" />
                                <span>:</span>
                                <input type="number" value={formData.minute} onChange={e => setFormData({ ...formData, minute: parseInt(e.target.value) })} min="0" max="59" />
                            </div>
                        </div>
                        <div className="form-group">
                            <label>Reporting Contacts (Email)</label>
                            <input type="text" value={formData.email_recipients} onChange={e => setFormData({ ...formData, email_recipients: e.target.value })} placeholder="security@company.com" />
                        </div>
                        <div style={{ gridColumn: 'span 2', display: 'flex', justifyContent: 'flex-end', gap: '1rem', marginTop: '1rem' }}>
                            <button type="button" className="btn btn-outline" onClick={() => setShowCreate(false)}>Dismiss</button>
                            <button type="submit" className="btn btn-primary">Activate Automation</button>
                        </div>
                    </form>
                </div>
            )}

            {loading && schedules.length === 0 ? (
                <div style={{ textAlign: 'center', padding: '5rem' }}>
                    <div className="spinner" style={{ margin: '0 auto' }} />
                </div>
            ) : (
                <div className="glass-panel" style={{ overflow: 'hidden' }}>
                    <table className="audit-table">
                        <thead>
                            <tr>
                                <th>Schedule Reference</th>
                                <th>Scope</th>
                                <th>Frequency</th>
                                <th>Status</th>
                                <th>Next Scheduled Execution</th>
                                <th style={{ textAlign: 'right' }}>Management</th>
                            </tr>
                        </thead>
                        <tbody>
                            {schedules.length > 0 ? schedules.map((s) => (
                                <tr key={s.id} style={{ opacity: s.is_active ? 1 : 0.5 }}>
                                    <td>
                                        <div style={{ fontWeight: '700', color: s.is_active ? 'var(--primary)' : 'inherit' }}>{s.name}</div>
                                        <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Mode: {s.scan_mode.toUpperCase()}</div>
                                    </td>
                                    <td style={{ fontFamily: 'monospace' }}>{s.network_prefix}</td>
                                    <td>
                                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.9rem' }}>
                                            <Calendar size={14} color="var(--primary)" />
                                            Every {s.interval_value} {s.interval_type === 'daily' ? 'day(s)' : s.interval_type === 'weekly' ? 'week(s)' : 'month(s)'}
                                        </div>
                                        <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginLeft: '1.2rem' }}>at {s.hour.toString().padStart(2, '0')}:{s.minute.toString().padStart(2, '0')} UTC</div>
                                    </td>
                                    <td>
                                        <span className={`status-badge ${s.is_active ? 'status-up' : 'status-down'}`}>
                                            {s.is_active ? 'AUTOMATION ACTIVE' : 'PAUSED'}
                                        </span>
                                    </td>
                                    <td>
                                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontWeight: '600' }}>
                                            <Clock size={14} color="var(--warning)" />
                                            {new Date(s.next_run_at).toLocaleString()}
                                        </div>
                                    </td>
                                    <td style={{ textAlign: 'right' }}>
                                        <div style={{ display: 'flex', gap: '0.5rem', justifyContent: 'flex-end' }}>
                                            <button className="btn btn-outline" onClick={() => toggleSchedule(s.id)} style={{ padding: '0.4rem', minWidth: 'auto' }} title={s.is_active ? "Pause" : "Resume"}>
                                                {s.is_active ? <PowerOff size={14} /> : <Power size={14} />}
                                            </button>
                                            <button className="btn btn-outline" onClick={() => deleteSchedule(s.id)} style={{ padding: '0.4rem', minWidth: 'auto', color: 'var(--danger)' }} title="Delete">
                                                <Trash2 size={14} />
                                            </button>
                                        </div>
                                    </td>
                                </tr>
                            )) : (
                                <tr>
                                    <td colSpan="6" style={{ textAlign: 'center', padding: '5rem', color: 'var(--text-secondary)' }}>
                                        <div style={{ marginBottom: '1rem', opacity: 0.2 }}><Activity size={48} /></div>
                                        No automated audit schedules configured.
                                    </td>
                                </tr>
                            )}
                        </tbody>
                    </table>
                </div>
            )}
        </div>
    );
};

export default AuditSchedules;
