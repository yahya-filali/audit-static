import React, { useState, useEffect } from 'react';
import { Shield, Key, Plus, Trash2, Globe, User, Lock, Terminal, RefreshCw } from 'lucide-react';

const API_BASE = "http://localhost:8000/api/v1";

const VaultManager = () => {
    const [credentials, setCredentials] = useState([]);
    const [loading, setLoading] = useState(true);
    const [showAdd, setShowAdd] = useState(false);
    const [editMode, setEditMode] = useState(null); // ID of credential being edited
    const [newCred, setNewCred] = useState({
        name: '',
        type: 'ssh',
        username: '',
        password: '',
        target_scope: ''
    });

    useEffect(() => {
        fetchCredentials();
    }, []);

    const fetchCredentials = async () => {
        setLoading(true);
        try {
            const res = await fetch(`${API_BASE}/vault/credentials`);
            const data = await res.json();
            setCredentials(data);
        } catch (e) {
            console.error("Vault retrieval failed", e);
        } finally {
            setLoading(false);
        }
    };

    const handleAdd = async (e) => {
        e.preventDefault();
        try {
            const res = await fetch(`${API_BASE}/vault/credentials`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(newCred)
            });
            if (res.ok) {
                setShowAdd(false);
                setNewCred({ name: '', type: 'ssh', username: '', password: '', target_scope: '' });
                fetchCredentials();
            }
        } catch {
            alert("Failed to store credential");
        }
    };

    const handleUpdate = async (e) => {
        e.preventDefault();
        try {
            const res = await fetch(`${API_BASE}/vault/credentials/${editMode}`, {
                method: 'PATCH',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(newCred)
            });
            if (res.ok) {
                setEditMode(null);
                setNewCred({ name: '', type: 'ssh', username: '', password: '', target_scope: '' });
                fetchCredentials();
            }
        } catch {
            alert("Failed to update credential");
        }
    };

    const startEdit = (cred) => {
        setEditMode(cred.id);
        setShowAdd(false);
        setNewCred({
            name: cred.name,
            type: cred.type,
            username: cred.username,
            password: '', // Don't show old password for security
            target_scope: cred.target_scope || ''
        });
    };

    const deleteCred = async (id) => {
        if (!confirm("Permanently remove this credential from the secure vault?")) return;
        try {
            await fetch(`${API_BASE}/vault/credentials/${id}`, { method: 'DELETE' });
            fetchCredentials();
        } catch {
            alert("Deletion failed");
        }
    };

    return (
        <div className="vault-view fade-in">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '2.5rem' }}>
                <div>
                    <h3 style={{ margin: 0, fontSize: '1.25rem' }}>Credentials Vault</h3>
                    <p style={{ margin: '0.25rem 0 0', color: 'var(--text-muted)', fontSize: '0.85rem' }}>Secure authorized access for deep infrastructure auditing</p>
                </div>
                {!editMode && (
                    <button className="btn btn-primary" onClick={() => { setShowAdd(!showAdd); setEditMode(null); }}>
                        <Plus size={16} /> {showAdd ? 'Cancel' : 'Add Credential'}
                    </button>
                )}
                {editMode && (
                    <button className="btn btn-outline" onClick={() => { setEditMode(null); setNewCred({ name: '', type: 'ssh', username: '', password: '', target_scope: '' }); }}>
                        Cancel Edit
                    </button>
                )}
            </div>

            {(showAdd || editMode) && (
                <div className="card fade-in" style={{ marginBottom: '2.5rem', border: '1px solid var(--primary-glow)' }}>
                    <h4 style={{ marginTop: 0, marginBottom: '1.5rem' }}>{editMode ? 'Modify Credential' : 'Register New Credential'}</h4>
                    <form onSubmit={editMode ? handleUpdate : handleAdd} style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '1.5rem' }}>
                        <div>
                            <label>Friendly Name</label>
                            <input type="text" placeholder="e.g. Production SSH" value={newCred.name} onChange={e => setNewCred({ ...newCred, name: e.target.value })} required />
                        </div>
                        <div>
                            <label>Auth Type</label>
                            <select value={newCred.type} onChange={e => setNewCred({ ...newCred, type: e.target.value })}>
                                <option value="ssh">SSH (Linux)</option>
                                <option value="windows">WMI (Windows)</option>
                                <option value="database">Database (SQL)</option>
                            </select>
                        </div>
                        <div>
                            <label>Username</label>
                            <input type="text" placeholder="root / admin" value={newCred.username} onChange={e => setNewCred({ ...newCred, username: e.target.value })} required />
                        </div>
                        <div>
                            <label>Password / Token {editMode && '(Leave blank to keep current)'}</label>
                            <input type="password" placeholder="••••••••" value={newCred.password} onChange={e => setNewCred({ ...newCred, password: e.target.value })} />
                        </div>
                        <div style={{ gridColumn: '1 / -1' }}>
                            <label>Target Address(es)</label>
                            <input type="text" placeholder="e.g. 192.168.1.10 or 192.168.1.0/24 (Leave blank for global fallback)" value={newCred.target_scope} onChange={e => setNewCred({ ...newCred, target_scope: e.target.value })} />
                        </div>
                        <div style={{ gridColumn: '1 / -1', display: 'flex', justifyContent: 'flex-end' }}>
                            <button type="submit" className="btn btn-primary">{editMode ? 'Update Secure Record' : 'Securely Store'}</button>
                        </div>
                    </form>
                </div>
            )}

            {loading ? (
                <div style={{ textAlign: 'center', padding: '5rem 0' }}>
                    <div className="spinner" style={{ margin: '0 auto 1.5rem' }} />
                </div>
            ) : (
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(320px, 1fr))', gap: '1.5rem' }}>
                    {credentials.length > 0 ? credentials.map(cred => (
                        <div key={cred.id} className="card" style={{ display: 'flex', alignItems: 'center', gap: '1.5rem', background: 'rgba(255,255,255,0.02)', border: editMode === cred.id ? '1px solid var(--primary)' : '1px solid var(--border)' }}>
                            <div style={{ background: 'rgba(56, 189, 248, 0.1)', padding: '1rem', borderRadius: '12px' }}>
                                {cred.type === 'ssh' ? <Terminal size={24} color="var(--primary)" /> : <Shield size={24} color="var(--warning)" />}
                            </div>
                            <div style={{ flex: 1 }}>
                                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                                    <h4 style={{ margin: 0, fontSize: '1rem' }}>{cred.name}</h4>
                                    <div style={{ display: 'flex', gap: '0.8rem' }}>
                                        <button onClick={() => startEdit(cred)} style={{ background: 'none', border: 'none', color: 'var(--primary)', cursor: 'pointer', opacity: 0.7 }} title="Modify Credential">
                                            <RefreshCw size={14} />
                                        </button>
                                        <button onClick={() => deleteCred(cred.id)} style={{ background: 'none', border: 'none', color: 'var(--danger)', cursor: 'pointer', opacity: 0.6 }} title="Purge Credential">
                                            <Trash2 size={14} />
                                        </button>
                                    </div>
                                </div>
                                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '1rem', marginTop: '0.5rem', fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                                    <span style={{ display: 'flex', alignItems: 'center', gap: '0.3rem' }}><User size={12} /> {cred.username}</span>
                                    <span style={{ display: 'flex', alignItems: 'center', gap: '0.3rem' }}><Globe size={12} /> {cred.target_scope || 'All Hosts'}</span>
                                    <span style={{ display: 'flex', alignItems: 'center', gap: '0.3rem', color: 'var(--success)' }}><Shield size={12} /> Encrypted</span>
                                </div>
                            </div>
                        </div>
                    )) : (
                        <div style={{ gridColumn: '1 / -1', textAlign: 'center', padding: '5rem', color: 'var(--text-muted)' }}>
                            <Key size={48} style={{ opacity: 0.1, marginBottom: '1.5rem' }} />
                            <p>No authorized credentials stored. Add access to enable deep infrastructure audits.</p>
                        </div>
                    )}
                </div>
            )}
        </div>
    );
};

export default VaultManager;
