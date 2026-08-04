import React, { useState } from 'react';
import { Database, Trash2, AlertOctagon, RefreshCw, ShieldAlert, CheckCircle } from 'lucide-react';

const API_BASE = "http://localhost:8000/api/v1";

const SystemMaintenance = () => {
    const [actionStatus, setActionStatus] = useState({ loading: false, result: null, error: null });

    const performMaintenance = async (endpoint, label, danger = false) => {
        const warning = danger
            ? `CRITICAL WARNING: This will permanently DELETE ALL DATA including credentials and user accounts. You will be logged out. Continue?`
            : `Are you sure you want to ${label}? This cannot be undone.`;

        if (!window.confirm(warning)) return;
        if (danger && !window.confirm("FINAL CONFIRMATION: Are you absolutely sure?")) return;

        setActionStatus({ loading: true, result: null, error: null });
        try {
            const res = await fetch(`${API_BASE}${endpoint}`, { method: 'DELETE' });
            const data = await res.json();

            if (res.ok) {
                setActionStatus({ loading: false, result: data.message, error: null });
                if (danger) {
                    // Log out if we wiped users
                    setTimeout(() => {
                        localStorage.clear();
                        window.location.reload();
                    }, 3000);
                }
            } else {
                setActionStatus({ loading: false, result: null, error: data.detail || "Action failed" });
            }
        } catch {
            setActionStatus({ loading: false, result: null, error: "Network communication error" });
        }
    };

    return (
        <div className="maintenance-hub fade-in">
            <div style={{ marginBottom: '2.5rem' }}>
                <h3 style={{ margin: 0, fontSize: '1.25rem', color: 'var(--text-primary)' }}>System Maintenance</h3>
                <p style={{ margin: '0.25rem 0 0', color: 'var(--text-muted)', fontSize: '0.85rem' }}>Clean databases, manage storage, and perform emergency data purges</p>
            </div>

            {actionStatus.result && (
                <div style={{ marginBottom: '2rem', padding: '1rem', border: '1px solid var(--success)', borderRadius: '8px', background: 'rgba(16, 185, 129, 0.05)', display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                    <CheckCircle size={20} color="var(--success)" />
                    <span style={{ color: 'var(--success)', fontWeight: '600' }}>{actionStatus.result}</span>
                </div>
            )}

            {actionStatus.error && (
                <div style={{ marginBottom: '2rem', padding: '1rem', border: '1px solid var(--danger)', borderRadius: '8px', background: 'rgba(239, 68, 68, 0.05)', display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                    <ShieldAlert size={20} color="var(--danger)" />
                    <span style={{ color: 'var(--danger)', fontWeight: '600' }}>{actionStatus.error}</span>
                </div>
            )}

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(350px, 1fr))', gap: '2rem' }}>
                {/* Audit History Cleanup */}
                <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', marginBottom: '0.5rem' }}>
                        <Database size={24} color="var(--primary)" />
                        <h4 style={{ margin: 0 }}>Clean Audit History</h4>
                    </div>
                    <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', margin: 0 }}>
                        Removes all scan jobs, port results, and discovery telemetry.
                        Your <strong>Credentials Vault</strong> and <strong>User Accounts</strong> will be preserved.
                    </p>
                    <button
                        className="btn btn-outline"
                        style={{ marginTop: 'auto', alignSelf: 'flex-start' }}
                        disabled={actionStatus.loading}
                        onClick={() => performMaintenance('/system/maintenance/clean-history', 'wipe scan results and telemetry')}
                    >
                        <Trash2 size={16} /> Purge Scan History
                    </button>
                </div>

                {/* Agent Clean */}
                <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', marginBottom: '0.5rem' }}>
                        <RefreshCw size={24} color="var(--warning)" />
                        <h4 style={{ margin: 0 }}>Agent Registry Cleanup</h4>
                    </div>
                    <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', margin: 0 }}>
                        Deregisters expansion agents that haven't sent a heartbeat recently.
                        Keeps your active fleet monitoring list clean.
                    </p>
                    <button
                        className="btn btn-outline"
                        style={{ marginTop: 'auto', alignSelf: 'flex-start' }}
                        disabled={actionStatus.loading}
                        onClick={() => performMaintenance('/system/maintenance/purge-agents', 'remove offline agents')}
                    >
                        <RefreshCw size={16} /> Prune Offline Agents
                    </button>
                </div>

                {/* Hard Reset */}
                <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: '1rem', border: '1px solid rgba(239, 68, 68, 0.3)', background: 'rgba(239, 68, 68, 0.02)' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', marginBottom: '0.5rem' }}>
                        <AlertOctagon size={24} color="var(--danger)" />
                        <h4 style={{ margin: 0, color: 'var(--danger)' }}>Global Factory Reset</h4>
                    </div>
                    <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', margin: 0 }}>
                        <strong>Wipes EVERYTHING.</strong> Resets the database to a blank state.
                        All credentials, users, integrations, and history will be lost permanently.
                    </p>
                    <button
                        className="btn btn-primary"
                        style={{ marginTop: 'auto', alignSelf: 'flex-start', background: 'var(--danger)' }}
                        disabled={actionStatus.loading}
                        onClick={() => performMaintenance('/system/maintenance/full-reset', 'perform a complete factory reset', true)}
                    >
                        <AlertOctagon size={16} /> Hard Reset Database
                    </button>
                </div>
            </div>
        </div>
    );
};

export default SystemMaintenance;
