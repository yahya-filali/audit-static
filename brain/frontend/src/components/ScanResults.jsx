import React, { useState, useEffect } from 'react';
import { BarChart3, Clock, FileDown, Activity, RefreshCw, Hash, Trash2, ShieldCheck, Zap, Square, Search, ChevronDown } from 'lucide-react';

const API_BASE = "http://localhost:8000/api/v1";

const GlassDropdown = ({ value, onChange, options, icon: Icon, minWidth = '160px' }) => {
    const [isOpen, setIsOpen] = useState(false);
    const dropdownRef = React.useRef(null);
    const [hoveredIndex, setHoveredIndex] = useState(null);

    useEffect(() => {
        const handleClickOutside = (event) => {
            if (dropdownRef.current && !dropdownRef.current.contains(event.target)) {
                setIsOpen(false);
            }
        };
        document.addEventListener('click', handleClickOutside);
        return () => document.removeEventListener('click', handleClickOutside);
    }, []);

    const selectedOption = options.find(opt => opt.value === value) || options[0];

    return (
        <div ref={dropdownRef} style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
            <div
                onClick={(e) => {
                    e.stopPropagation();
                    setIsOpen(!isOpen);
                }}
                style={{
                    display: 'flex',
                    alignItems: 'center',
                    padding: '0 0.75rem',
                    height: '44px',
                    cursor: 'pointer',
                    minWidth: minWidth,
                    transition: 'background 0.2s',
                    background: isOpen ? 'rgba(255,255,255,0.05)' : 'transparent',
                    userSelect: 'none'
                }}
            >
                {Icon && <Icon size={14} style={{ color: 'var(--text-muted)', marginRight: '0.5rem' }} />}
                <span style={{ fontSize: '0.8rem', fontWeight: '600', color: 'var(--text-primary)', flex: 1 }}>
                    {selectedOption.label}
                </span>
                <ChevronDown size={12} style={{
                    color: 'var(--text-muted)',
                    transition: 'transform 0.2s',
                    transform: isOpen ? 'rotate(180deg)' : 'rotate(0)'
                }} />
            </div>

            {isOpen && (
                <div style={{
                    position: 'absolute',
                    top: 'calc(100% + 5px)',
                    left: 0,
                    right: 0,
                    background: 'rgba(15, 23, 42, 0.95)',
                    backdropFilter: 'blur(20px)',
                    border: '1px solid var(--border)',
                    borderRadius: '8px',
                    boxShadow: '0 10px 25px -5px rgba(0, 0, 0, 0.5), 0 8px 10px -6px rgba(0, 0, 0, 0.5)',
                    zIndex: 9999,
                    overflow: 'hidden',
                    padding: '0.4rem'
                }}>
                    {options.map((opt, idx) => (
                        <div
                            key={opt.value}
                            onMouseDown={(e) => {
                                e.preventDefault();
                                e.stopPropagation();
                                onChange(opt.value);
                                setIsOpen(false);
                            }}
                            onMouseEnter={() => setHoveredIndex(idx)}
                            onMouseLeave={() => setHoveredIndex(null)}
                            style={{
                                padding: '0.6rem 0.8rem',
                                fontSize: '0.8rem',
                                fontWeight: '600',
                                color: value === opt.value ? 'var(--primary)' : 'var(--text-secondary)',
                                cursor: 'pointer',
                                borderRadius: '6px',
                                background: value === opt.value ? 'rgba(56, 189, 248, 0.1)' :
                                    (hoveredIndex === idx ? 'rgba(255,255,255,0.05)' : 'transparent'),
                                transition: 'all 0.2s'
                            }}
                        >
                            {opt.label}
                        </div>
                    ))}
                </div>
            )}
        </div>
    );
};

const ScanResults = () => {
    const [scans, setScans] = useState([]);
    const [loading, setLoading] = useState(true);
    const [searchQuery, setSearchQuery] = useState('');
    const [statusFilter, setStatusFilter] = useState('all');

    const fetchScans = async (silent = false) => {
        if (!silent) setLoading(true);
        try {
            const res = await fetch(`${API_BASE}/scans?limit=50`);
            const data = await res.json();
            setScans(data.scans || []);
        } catch {
            console.error("Audit log retrieval failed");
        } finally {
            if (!silent) setLoading(false);
        }
    };

    useEffect(() => {
        // Initial non-silent fetch
        fetchScans();
    }, []);

    useEffect(() => {
        // Background polling (always silent)
        const getPollInterval = () => {
            return scans.some(s => s.status === 'running') ? 3000 : 10000;
        };

        const timer = setTimeout(() => {
            fetchScans(true);
        }, getPollInterval());

        return () => clearTimeout(timer);
    }, [scans]);

    const deleteScan = async (scanId) => {
        if (!confirm("Permanently delete this audit record and all associated results?")) return;
        try {
            const res = await fetch(`${API_BASE}/scan/${scanId}`, { method: 'DELETE' });
            if (res.ok) {
                setScans(scans.filter(s => s.scan_id !== scanId));
            } else {
                const error = await res.json();
                alert(`Deletion failed: ${error.detail || 'Unknown error'}`);
            }
        } catch {
            alert("Network error: Could not reach the auditing server.");
        }
    };

    const cancelScan = async (scanId) => {
        if (!confirm("Stop this scan in progress? Incomplete results will be saved.")) return;
        try {
            const res = await fetch(`${API_BASE}/scan/${scanId}/cancel`, { method: 'POST' });
            if (res.ok) {
                // Optimistic UI update
                setScans(scans.map(s => s.scan_id === scanId ? { ...s, status: 'cancelling' } : s));
            } else {
                alert("Failed to stop scan");
            }
        } catch {
            alert("Network error");
        }
    };

    const clearAllHistory = async () => {
        if (!confirm("CRITICAL CAUTION: This will permanently wipe ALL scan history. This action cannot be undone. Proceed?")) return;
        try {
            const res = await fetch(`${API_BASE}/scans/clear`, { method: 'DELETE' });
            if (res.ok) {
                const data = await res.json();
                setScans(scans.filter(s => s.status === 'running')); // Keep running scans
                alert(data.message);
            } else {
                const error = await res.json();
                alert(`History purge failed: ${error.detail || 'Unknown error'}`);
            }
        } catch {
            alert("Network error: Could not reach the auditing server.");
        }
    };



    const downloadCSV = async (scanId) => {
        try {
            const res = await fetch(`${API_BASE}/reports/csv?scan_id=${scanId}`);
            const blob = await res.blob();
            const url = window.URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `audit_report_${scanId}.csv`;
            a.click();
        } catch {
            alert("Report Export Failed");
        }
    };


    const filteredScans = (scans || []).filter(scan => {
        const matchesSearch = !searchQuery ||
            (scan.scan_id && scan.scan_id.toLowerCase().includes(searchQuery.toLowerCase())) ||
            (scan.scan_mode && scan.scan_mode.toLowerCase().includes(searchQuery.toLowerCase())) ||
            (scan.status && scan.status.toLowerCase().includes(searchQuery.toLowerCase()));

        const matchesStatus = statusFilter === 'all' ||
            (scan.status || '').toLowerCase() === statusFilter;

        return matchesSearch && matchesStatus;
    });

    return (
        <div className="scans-log fade-in">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end', marginBottom: '1.5rem' }}>
                <div>
                    <h3 style={{ margin: 0, fontSize: '1.5rem', display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                        <Clock size={24} color="var(--primary)" /> Audit History
                    </h3>
                    <p style={{ margin: '0.25rem 0 0', color: 'var(--text-muted)', fontSize: '0.85rem' }}>Retrospective log of infrastructure scanning activities</p>
                </div>
                <div style={{ display: 'flex', gap: '0.8rem' }}>

                    <button className="btn btn-outline" style={{ padding: '0.6rem 1.2rem', gap: '0.6rem', color: 'var(--danger)', borderColor: 'rgba(239, 68, 68, 0.2)' }} onClick={clearAllHistory}>
                        <Trash2 size={18} /> Purge All
                    </button>
                    <button className="btn btn-outline" onClick={() => fetchScans()} title="Refresh Logs" style={{ padding: '0.6rem 1.2rem', gap: '0.6rem' }}>
                        <RefreshCw size={18} className={loading ? 'spin' : ''} /> Refresh
                    </button>
                </div>
            </div>

            {/* Refined Filter Command Bar */}
            <div style={{
                marginBottom: '2rem',
                display: 'flex',
                alignItems: 'center',
                background: 'rgba(255, 255, 255, 0.03)',
                borderRadius: '10px',
                border: '1px solid var(--border)',
                backdropFilter: 'blur(10px)',
                height: '44px'
            }}>
                {/* Search Section */}
                <div style={{ display: 'flex', alignItems: 'center', flex: 1, padding: '0 1rem' }}>
                    <Search size={14} style={{ color: 'var(--text-muted)', marginRight: '0.75rem' }} />
                    <input
                        type="text"
                        placeholder="Search Scan IDs, modes, or status..."
                        value={searchQuery}
                        onChange={(e) => setSearchQuery(e.target.value)}
                        style={{
                            width: '100%',
                            background: 'transparent',
                            border: 'none',
                            fontSize: '0.85rem',
                            color: 'var(--text-primary)',
                            padding: '10px 0'
                        }}
                    />
                </div>

                <div style={{ width: '1px', height: '24px', background: 'var(--border)' }}></div>

                {/* Status Section */}
                <GlassDropdown
                    value={statusFilter}
                    onChange={setStatusFilter}
                    icon={Activity}
                    minWidth="160px"
                    options={[
                        { value: 'all', label: 'All Statuses' },
                        { value: 'completed', label: 'Completed Only' },
                        { value: 'running', label: 'Active Scans' },
                        { value: 'failed', label: 'Failed' },
                        { value: 'cancelling', label: 'Stopped' }
                    ]}
                />

                {(searchQuery || statusFilter !== 'all') && (
                    <>
                        <div style={{ width: '1px', height: '24px', background: 'var(--border)' }}></div>
                        <button
                            onClick={() => { setSearchQuery(''); setStatusFilter('all'); }}
                            style={{
                                background: 'transparent',
                                color: '#ef4444',
                                border: 'none',
                                padding: '0 1.25rem',
                                height: '100%',
                                borderTopRightRadius: '10px',
                                borderBottomRightRadius: '10px',
                                fontSize: '0.7rem',
                                fontWeight: '800',
                                cursor: 'pointer',
                                transition: 'background 0.2s'
                            }}
                            onMouseOver={(e) => e.target.style.background = 'rgba(239, 68, 68, 0.05)'}
                            onMouseOut={(e) => e.target.style.background = 'transparent'}
                        >
                            RESET
                        </button>
                    </>
                )}
            </div>

            {loading ? (
                <div style={{ textAlign: 'center', padding: '8rem 0' }}>
                    <div className="spinner" style={{ margin: '0 auto 1.5rem' }} />
                    <p style={{ color: 'var(--text-secondary)' }}>Retrieving scan telemetry...</p>
                </div>
            ) : (
                <div className="glass-panel" style={{ overflow: 'hidden' }}>
                    <table className="audit-table">
                        <thead>
                            <tr>
                                <th><div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}><Hash size={14} /> Scan ID</div></th>
                                <th><div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}><Clock size={14} /> Temporal Stamp</div></th>
                                <th>Targets Found</th>
                                <th><div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}><Activity size={14} /> Audit Status</div></th>
                                <th>Mode / Quality</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            {filteredScans.length > 0 ? filteredScans.map((scan) => (
                                <tr key={scan.scan_id || Math.random()}>
                                    <td style={{ fontWeight: '600', color: 'var(--text-primary)', fontSize: '0.85rem' }}>
                                        {scan.scan_id?.substring(0, 13).toUpperCase() || "N/A"}
                                    </td>
                                    <td style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                                        {scan.started_at ? new Date(scan.started_at).toLocaleString() : "Never"}
                                    </td>
                                    <td>
                                        <div style={{ fontSize: '1rem', fontWeight: '700' }}>{scan.discovered_count || 0}</div>
                                        <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>Inventory Assets</div>
                                    </td>
                                    <td>
                                        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.4rem' }}>
                                            <span className={`status-badge ${scan.status === 'completed' ? 'status-up' : scan.status === 'running' ? 'status-running' : 'status-down'}`} style={{ textTransform: 'uppercase', width: 'fit-content' }}>
                                                {scan.status || "Unknown"}
                                            </span>
                                            {scan.status === 'running' && (
                                                <div style={{ width: '100px', height: '4px', background: 'rgba(255,255,255,0.05)', borderRadius: '2px', overflow: 'hidden' }}>
                                                    <div style={{
                                                        width: `${scan.progress || 0}%`,
                                                        height: '100%',
                                                        background: 'var(--primary)',
                                                        boxShadow: '0 0 8px var(--primary-glow)',
                                                        transition: 'width 0.4s ease'
                                                    }} />
                                                </div>
                                            )}
                                        </div>
                                    </td>
                                    <td>
                                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                                            <div className="quality-pill" style={{
                                                background: scan.scan_mode === 'extreme' ? 'rgba(239, 68, 68, 0.1)' :
                                                    scan.scan_mode === 'deep' ? 'rgba(56, 189, 248, 0.1)' :
                                                        'rgba(16, 185, 129, 0.1)',
                                                color: scan.scan_mode === 'extreme' ? 'var(--danger)' :
                                                    scan.scan_mode === 'deep' ? 'var(--primary)' :
                                                        'var(--success)',
                                                borderColor: scan.scan_mode === 'extreme' ? 'rgba(239, 68, 68, 0.2)' :
                                                    scan.scan_mode === 'deep' ? 'rgba(56, 189, 248, 0.2)' :
                                                        'rgba(16, 185, 129, 0.2)'
                                            }}>
                                                {scan.scan_mode === 'comprehensive' ? 'ENUMERATION' :
                                                    scan.scan_mode === 'baseline' ? 'BASELINE' :
                                                        scan.scan_mode === 'authenticated' ? 'AUTHENTICATED' :
                                                            scan.scan_mode === 'expansion' ? 'EXPANSION' : 'LEGACY'}
                                            </div>
                                        </div>
                                    </td>
                                    <td>
                                        <div style={{ display: 'flex', gap: '0.5rem' }}>
                                            {scan.status === 'running' && (
                                                <button
                                                    className="btn btn-outline"
                                                    onClick={() => cancelScan(scan.scan_id)}
                                                    style={{ padding: '0.4rem 0.8rem', fontSize: '0.75rem', color: 'var(--warning)', borderColor: 'rgba(245, 158, 11, 0.4)' }}
                                                    title="Stop Scan"
                                                >
                                                    <Square size={14} fill="currentColor" />
                                                </button>
                                            )}
                                            <button
                                                className="btn btn-outline"
                                                onClick={() => downloadCSV(scan.scan_id)}
                                                style={{ padding: '0.4rem 0.8rem', fontSize: '0.75rem' }}
                                                disabled={scan.status !== 'completed'}
                                                title="Export CSV"
                                            >
                                                <FileDown size={14} />
                                            </button>
                                            <button
                                                className="btn btn-outline"
                                                onClick={() => deleteScan(scan.scan_id)}
                                                style={{ padding: '0.4rem 0.8rem', fontSize: '0.75rem', color: 'var(--danger)', borderColor: 'rgba(239, 68, 68, 0.1)' }}
                                                title="Delete Audit Record"
                                                disabled={scan.status === 'running'}
                                            >
                                                <Trash2 size={14} />
                                            </button>
                                        </div>
                                    </td>
                                </tr>
                            )) : (
                                <tr>
                                    <td colSpan="6" style={{ textAlign: 'center', padding: '5rem', color: 'var(--text-secondary)' }}>
                                        <div style={{ margin: '0 auto 1.5rem', opacity: 0.2 }}><BarChart3 size={48} /></div>
                                        No scanning activities registered in the database.
                                    </td>
                                </tr>
                            )}
                        </tbody>
                    </table>
                </div>
            )}
            <style>{`
                .quality-pill {
                    display: inline-flex;
                    align-items: center;
                    gap: 0.3rem;
                    background: rgba(16, 185, 129, 0.1);
                    color: var(--success);
                    border: 1px solid rgba(16, 185, 129, 0.2);
                    padding: 0.25rem 0.6rem;
                    border-radius: 20px;
                    font-size: 0.7rem;
                    font-weight: 700;
                    letter-spacing: 0.05em;
                }
                .spin-icon {
                    animation: spin 1s linear infinite;
                }
            `}</style>
        </div>
    );
};

export default ScanResults;
