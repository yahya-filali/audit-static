import React, { useState, useEffect } from 'react';
import { Search, RefreshCw, Globe, Server, Activity, Clock, Layers, Shield, ShieldCheck, Info, HelpCircle, Monitor, Trash2, ChevronDown, ChevronUp } from 'lucide-react';

const API_BASE = "http://localhost:8000/api/v1";

const TruncatedText = ({ text, limit = 120 }) => {
    const [expanded, setExpanded] = useState(false);
    if (!text) return null;
    if (text.length <= limit) return <span>{text}</span>;

    return (
        <span>
            {expanded ? text : `${text.substring(0, limit)}...`}
            <button
                onClick={() => setExpanded(!expanded)}
                style={{
                    background: 'none',
                    border: 'none',
                    color: 'var(--primary)',
                    fontSize: '0.65rem',
                    fontWeight: '700',
                    cursor: 'pointer',
                    padding: '0 0.3rem',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '0.1rem'
                }}
            >
                {expanded ? <><ChevronUp size={10} /> LESS</> : <><ChevronDown size={10} /> MORE</>}
            </button>
        </span>
    );
};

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

const HostsInventory = () => {
    const [hosts, setHosts] = useState([]);
    const [loading, setLoading] = useState(true);
    const [filter, setFilter] = useState('');
    const [statusFilter, setStatusFilter] = useState('all');
    const [groupBy, setGroupBy] = useState('none'); // none, node
    const [expandedGroups, setExpandedGroups] = useState(new Set(['all']));
    const [expandedHosts, setExpandedHosts] = useState(new Set());

    const fetchHosts = async (silent = false) => {
        if (!silent) setLoading(true);
        try {
            const res = await fetch(`${API_BASE}/hosts`);
            if (!res.ok) throw new Error(`Fetch failed: ${res.status}`);
            const data = await res.json();
            setHosts(Array.isArray(data) ? data : []);
        } catch (e) {
            console.error("Discovery error", e);
        } finally {
            if (!silent) setLoading(false);
        }
    };

    useEffect(() => {
        fetchHosts();
        const interval = setInterval(() => fetchHosts(true), 10000);
        return () => clearInterval(interval);
    }, []);

    const toggleHost = (ip) => {
        const next = new Set(expandedHosts);
        if (next.has(ip)) next.delete(ip);
        else next.add(ip);
        setExpandedHosts(next);
    };

    const toggleGroup = (group) => {
        const next = new Set(expandedGroups);
        if (next.has(group)) next.delete(group);
        else next.add(group);
        setExpandedGroups(next);
    };

    const purgeHosts = async () => {
        if (!confirm("PURGE ASSETS: This will clear discovered host details from the infrastructure map but keep your Scan History metadata. Proceed?")) return;

        try {
            const res = await fetch(`${API_BASE}/hosts/purge`, { method: 'DELETE' });
            if (res.ok) {
                const data = await res.json();
                alert(data.message);
                fetchHosts(); // Refresh the list (should be empty now)
            } else {
                alert("Failed to clear assets.");
            }
        } catch (e) {
            console.error("Purge error", e);
            alert("Network error: Could not reach the server.");
        }
    };

    const filteredHosts = hosts.filter(host => {
        const matchesSearch = host.ip_address.includes(filter) ||
            (host.hostname && host.hostname.toLowerCase().includes(filter.toLowerCase())) ||
            (host.os_info && host.os_info.toLowerCase().includes(filter.toLowerCase()));
        const matchesStatus = statusFilter === 'all' || host.status === statusFilter;
        return matchesSearch && matchesStatus;
    });

    const groupedHosts = React.useMemo(() => {
        if (groupBy === 'none') return { 'All Assets': filteredHosts };

        return filteredHosts.reduce((acc, host) => {
            const key = host.scanned_by || 'Unknown Node';
            if (!acc[key]) acc[key] = [];
            acc[key].push(host);
            return acc;
        }, {});
    }, [filteredHosts, groupBy]);

    const getOsIcon = (osInfo) => {
        const os = (osInfo || '').toLowerCase();
        if (os.includes('win')) return <Monitor size={14} color="#3b82f6" />;
        if (os.includes('linux') || os.includes('ubuntu') || os.includes('debian')) return <Server size={14} color="#f59e0b" />;
        if (os.includes('android')) return <Globe size={14} color="#10b981" />;
        if (os.includes('macos') || os.includes('darwin') || os.includes('apple')) return <Monitor size={14} color="#94a3b8" />;
        if (os.includes('cisco') || os.includes('switch') || os.includes('network') || os.includes('ios')) return <Layers size={14} color="#8b5cf6" />;
        if (os.includes('bsd')) return <ShieldCheck size={14} color="#ef4444" />;
        return <HelpCircle size={14} color="var(--text-muted)" />;
    };

    return (
        <div className="hosts-view fade-in">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end', marginBottom: '1.5rem' }}>
                <h3 style={{ margin: 0, fontSize: '1.5rem', display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                    <Globe size={24} color="var(--primary)" /> Infrastructure Map
                </h3>
                <div style={{ display: 'flex', gap: '0.8rem' }}>
                    <button className="btn btn-outline" onClick={() => fetchHosts()} title="Refresh Active Assets" style={{ padding: '0.6rem 1.2rem', gap: '0.6rem' }}>
                        <RefreshCw size={18} color="var(--primary)" className={loading ? 'spin' : ''} /> Refresh
                    </button>
                    <button className="btn btn-outline" onClick={purgeHosts} title="Purge Assets" style={{ padding: '0.6rem 1.2rem', gap: '0.6rem', color: 'var(--danger)' }}>
                        <Trash2 size={18} /> Purge Map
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
                        placeholder="IP, Host, or OS..."
                        value={filter}
                        onChange={(e) => setFilter(e.target.value)}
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
                    minWidth="140px"
                    options={[
                        { value: 'all', label: 'Any Status' },
                        { value: 'up', label: 'Active Hosts' },
                        { value: 'down', label: 'Inactive' }
                    ]}
                />

                <div style={{ width: '1px', height: '24px', background: 'var(--border)' }}></div>

                {/* Grouping Section */}
                <GlassDropdown
                    value={groupBy}
                    onChange={setGroupBy}
                    icon={Layers}
                    minWidth="150px"
                    options={[
                        { value: 'none', label: 'Ungrouped' },
                        { value: 'node', label: 'By Scan Node' }
                    ]}
                />

                {(filter || statusFilter !== 'all' || groupBy !== 'none') && (
                    <>
                        <div style={{ width: '1px', height: '24px', background: 'var(--border)' }}></div>
                        <button
                            onClick={() => { setFilter(''); setStatusFilter('all'); setGroupBy('none'); }}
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
                <div style={{ textAlign: 'center', padding: '10rem 0' }}>
                    <div className="spinner" style={{ margin: '0 auto 1.5rem', width: '40px', height: '40px' }} />
                    <p style={{ color: 'var(--text-secondary)', fontSize: '0.95rem' }}>Synchronizing local asset registry...</p>
                </div>
            ) : (
                <div className="glass-panel" style={{ overflow: 'hidden' }}>
                    <table className="audit-table">
                        <thead>
                            <tr>
                                <th><div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}><Globe size={14} /> Address Space</div></th>
                                <th><div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}><Server size={14} /> Authority Name</div></th>
                                <th><div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}><Layers size={14} /> OS Fingerprint</div></th>
                                <th><div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}><Activity size={14} /> Status</div></th>
                                <th>Professional Services</th>
                                <th><div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}><Clock size={14} /> Last Scan</div></th>
                                <th style={{ textAlign: 'right' }}>Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            {Object.keys(groupedHosts).length > 0 ? Object.entries(groupedHosts).map(([groupName, groupHosts], gidx) => (
                                <React.Fragment key={gidx}>
                                    {groupBy !== 'none' && (
                                        <tr
                                            onClick={() => toggleGroup(groupName)}
                                            style={{ cursor: 'pointer', background: 'rgba(255,255,255,0.03)' }}
                                        >
                                            <td colSpan="7" style={{ padding: '0.8rem 1rem', borderBottom: '1px solid var(--border)' }}>
                                                <div style={{ display: 'flex', alignItems: 'center', gap: '0.8rem' }}>
                                                    <div style={{
                                                        transform: expandedGroups.has(groupName) ? 'rotate(0deg)' : 'rotate(-90deg)',
                                                        transition: 'transform 0.2s'
                                                    }}>
                                                        <HelpCircle size={14} />
                                                    </div>
                                                    <span style={{ fontWeight: '700', fontSize: '0.9rem', color: 'var(--primary)' }}>
                                                        {groupName}
                                                        <span style={{ marginLeft: '0.5rem', color: 'var(--text-muted)', fontWeight: '400' }}>({groupHosts.length} hosts)</span>
                                                    </span>
                                                </div>
                                            </td>
                                        </tr>
                                    )}
                                    {(groupBy === 'none' || expandedGroups.has(groupName)) && groupHosts.map((host, idx) => {
                                        const displayOs = host.audit_data?.os_release || host.os_info || 'Unknown';
                                        return (
                                            <React.Fragment key={`${gidx}-${idx}`}>
                                                <tr>
                                                    <td style={{ fontWeight: '600', color: 'var(--primary)', fontFamily: 'monospace' }}>{host.ip_address}</td>
                                                    <td>{host.hostname || <span style={{ opacity: 0.3 }}>unresolved</span>}</td>
                                                    <td>
                                                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                                                            {getOsIcon(displayOs)}
                                                            <div style={{ fontSize: '0.85rem', fontWeight: '500' }}>{displayOs}</div>
                                                            {host.audit_data?.security && (
                                                                <div style={{ display: 'flex', gap: '0.3rem', marginLeft: '0.5rem', opacity: 0.7 }}>
                                                                    {host.audit_data.security.antivirus === "Active" && <ShieldCheck size={12} color="var(--success)" title="AV Active" />}
                                                                    {host.audit_data.security.encryption !== "None" && <Layers size={12} color="var(--primary)" title="Encrypted" />}
                                                                </div>
                                                            )}
                                                        </div>
                                                    </td>
                                                    <td>
                                                        <span className={`status-badge ${host.status === 'up' ? 'status-up' : 'status-down'}`}>
                                                            {host.status === 'up' ? 'ONLINE' : 'OFFLINE'}
                                                        </span>
                                                    </td>
                                                    <td>
                                                        <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }}>
                                                            {host.ports && host.ports.length > 0 ? host.ports.map((p, pidx) => (
                                                                <div key={pidx} className="port-chip" title={p.service_name}>
                                                                    <span className="port-num">{p.port_number}</span>
                                                                    <span className="port-svc">{p.service_name || 'unknown'}</span>
                                                                </div>
                                                            )) : <span style={{ color: 'var(--text-muted)', fontSize: '0.8rem' }}>No open ports</span>}
                                                        </div>
                                                    </td>
                                                    <td style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>
                                                        {new Date(host.last_seen).toLocaleString()}
                                                    </td>
                                                    <td style={{ textAlign: 'right' }}>
                                                        {host.audit_data ? (
                                                            <button
                                                                className="btn btn-sm"
                                                                onClick={() => toggleHost(host.ip_address)}
                                                                style={{
                                                                    padding: '0.2rem 0.6rem',
                                                                    fontSize: '0.7rem',
                                                                    background: expandedHosts.has(host.ip_address) ? 'var(--primary)' : 'rgba(56, 189, 248, 0.1)',
                                                                    color: expandedHosts.has(host.ip_address) ? 'white' : 'var(--primary)',
                                                                    border: '1px solid var(--primary)',
                                                                    borderRadius: '4px',
                                                                    cursor: 'pointer'
                                                                }}
                                                            >
                                                                {expandedHosts.has(host.ip_address) ? 'COLLAPSE' : 'SHOW DETAILS'}
                                                            </button>
                                                        ) : (
                                                            <span style={{ fontSize: '0.65rem', color: 'var(--text-muted)', opacity: 0.5 }}>-</span>
                                                        )}
                                                    </td>
                                                </tr>
                                                {host.audit_data && expandedHosts.has(host.ip_address) && (
                                                    <tr key={`${gidx}-${idx}-deep`} style={{ background: 'rgba(56, 189, 248, 0.02)' }} className="fade-in">
                                                        <td colSpan="7" style={{ padding: '0.8rem 1.5rem', borderTop: 'none' }}>
                                                            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: '2rem', width: '100%', marginBottom: '1.5rem' }}>
                                                                {/* Column 1: Identity & Meta */}
                                                                <div>
                                                                    <div style={{ borderBottom: '1px solid var(--border)', paddingBottom: '0.5rem', marginBottom: '1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                                                                        <ShieldCheck size={14} color="var(--primary)" />
                                                                        <span style={{ fontWeight: '700', fontSize: '0.8rem', textTransform: 'uppercase' }}>System Identity</span>
                                                                        {host.audit_data.source === 'agent_heartbeat' && (
                                                                            <span style={{ marginLeft: 'auto', fontSize: '0.6rem', background: 'rgba(56, 189, 248, 0.1)', color: 'var(--primary)', padding: '0.1rem 0.4rem', borderRadius: '4px', border: '1px solid var(--primary)', fontWeight: '800' }}>LIVE AGENT DATA</span>
                                                                        )}
                                                                    </div>
                                                                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.8rem' }}>
                                                                        <div>
                                                                            <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>OS Image</div>
                                                                            <div style={{ color: 'var(--text-primary)', fontWeight: '600' }}>{host.audit_data?.os_release || 'N/A'}</div>
                                                                            <div style={{ fontSize: '0.65rem', color: 'var(--text-muted)' }}>{host.audit_data?.kernel || ''}</div>
                                                                        </div>
                                                                        <div>
                                                                            <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>Scanner Context</div>
                                                                            <div style={{ color: 'var(--primary)', fontWeight: '700' }}>{host.scanned_by}</div>
                                                                            <div style={{ fontSize: '0.65rem', color: 'var(--text-muted)' }}>Network Context: {host.network}</div>
                                                                        </div>
                                                                        <div>
                                                                            <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem', marginBottom: '0.3rem' }}>Authorized Users</div>
                                                                            <div style={{ display: 'flex', gap: '0.3rem', flexWrap: 'wrap' }}>
                                                                                {(host.audit_data?.system_users || []).length > 0 ? host.audit_data.system_users.map((u, uidx) => (
                                                                                    <span key={uidx} style={{ fontSize: '0.65rem', background: 'rgba(255,255,255,0.05)', padding: '0.1rem 0.4rem', borderRadius: '4px', border: '1px solid var(--border)' }}>{u}</span>
                                                                                )) : <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>No local users detected</span>}
                                                                            </div>
                                                                        </div>
                                                                        {host.audit_data?.capabilities && (
                                                                            <div>
                                                                                <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem', marginBottom: '0.3rem' }}>Platform Capabilities</div>
                                                                                <div style={{ display: 'flex', gap: '0.5rem' }}>
                                                                                    {host.audit_data.capabilities?.docker && <span className="quality-pill" style={{ fontSize: '0.6rem', padding: '0.1rem 0.4rem' }}>DOCKER</span>}
                                                                                    {host.audit_data.capabilities?.kubernetes && <span className="quality-pill" style={{ fontSize: '0.6rem', padding: '0.1rem 0.4rem' }}>K8S</span>}
                                                                                </div>
                                                                            </div>
                                                                        )}
                                                                    </div>
                                                                </div>

                                                                {/* Column 2: Hardening & Security */}
                                                                <div>
                                                                    <div style={{ borderBottom: '1px solid var(--border)', paddingBottom: '0.5rem', marginBottom: '1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                                                                        <ShieldCheck size={14} color="var(--success)" />
                                                                        <span style={{ fontWeight: '700', fontSize: '0.8rem', textTransform: 'uppercase' }}>Hardening & Security</span>
                                                                    </div>
                                                                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.8rem' }}>
                                                                        {host.audit_data.security ? (
                                                                            <>
                                                                                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                                                                                    <span style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>Antivirus Status</span>
                                                                                    <span style={{
                                                                                        fontSize: '0.75rem',
                                                                                        fontWeight: '700',
                                                                                        color: host.audit_data?.security?.antivirus === "Active" ? 'var(--success)' : 'var(--danger)'
                                                                                    }}>
                                                                                        {host.audit_data?.security?.antivirus || "Unknown"}
                                                                                    </span>
                                                                                </div>
                                                                                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                                                                                    <span style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>Host Firewall</span>
                                                                                    <span style={{
                                                                                        fontSize: '0.75rem',
                                                                                        fontWeight: '700',
                                                                                        color: (host.audit_data?.security?.firewall_profiles_active > 0 || !host.audit_data?.security?.firewall?.includes("inactive")) ? 'var(--success)' : 'var(--warning)'
                                                                                    }}>
                                                                                        {host.audit_data?.security?.firewall || (host.audit_data?.security?.firewall_profiles_active + " profiles active")}
                                                                                    </span>
                                                                                </div>
                                                                                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                                                                                    <span style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>Disk Encryption</span>
                                                                                    <span style={{
                                                                                        fontSize: '0.75rem',
                                                                                        fontWeight: '700',
                                                                                        color: host.audit_data?.security?.encryption !== "None" ? 'var(--primary)' : 'var(--text-muted)'
                                                                                    }}>
                                                                                        {host.audit_data?.security?.encryption || "None"}
                                                                                    </span>
                                                                                </div>
                                                                                {host.audit_data?.security?.updates_pending !== undefined && (
                                                                                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                                                                                        <span style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>Pending patches</span>
                                                                                        <span style={{
                                                                                            fontSize: '0.75rem',
                                                                                            fontWeight: '700',
                                                                                            color: host.audit_data?.security?.updates_pending === "0" ? 'var(--success)' : 'var(--warning)'
                                                                                        }}>
                                                                                            {host.audit_data?.security?.updates_pending} updates
                                                                                        </span>
                                                                                    </div>
                                                                                )}
                                                                            </>
                                                                        ) : (
                                                                            <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)', fontStyle: 'italic' }}>
                                                                                No security configuration data collected yet.
                                                                            </div>
                                                                        )}
                                                                    </div>
                                                                </div>

                                                                {/* Column 3: Resources & Expert Discovery */}
                                                                <div>
                                                                    <div style={{ borderBottom: '1px solid var(--border)', paddingBottom: '0.5rem', marginBottom: '1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                                                                        <Activity size={14} color="var(--primary)" />
                                                                        <span style={{ fontWeight: '700', fontSize: '0.8rem', textTransform: 'uppercase' }}>Expert Discovery</span>
                                                                    </div>
                                                                    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                                                                        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
                                                                            <div>
                                                                                <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>CPU Model</div>
                                                                                <div style={{ fontSize: '0.8rem', fontWeight: '600' }}>{String(host.audit_data?.hardware?.cpu || 'N/A')}</div>
                                                                            </div>
                                                                            <div>
                                                                                <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>Memory / Uptime</div>
                                                                                <div style={{ fontSize: '0.8rem', fontWeight: '600' }}>{String(host.audit_data?.hardware?.memory || 'N/A')}</div>
                                                                                <div style={{ fontSize: '0.65rem', color: 'var(--success)' }}>{host.audit_data?.uptime || ''}</div>
                                                                            </div>
                                                                        </div>
                                                                        <div>
                                                                            <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem', marginBottom: '0.3rem' }}>Active Networking</div>
                                                                            <div style={{ display: 'flex', gap: '0.3rem', flexWrap: 'wrap' }}>
                                                                                {host.audit_data?.expert?.networking && host.audit_data.expert.networking.length > 0 ? host.audit_data.expert.networking.map((n, nidx) => (
                                                                                    <span key={nidx} style={{ fontSize: '0.65rem', background: 'rgba(56, 189, 248, 0.05)', color: 'var(--primary)', padding: '0.1rem 0.4rem', borderRadius: '4px', border: '1px solid rgba(56, 189, 248, 0.2)' }}>{n}</span>
                                                                                )) : <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>Default Interface Only</span>}
                                                                            </div>
                                                                        </div>
                                                                        <div>
                                                                            <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem', marginBottom: '0.3rem' }}>Running Services</div>
                                                                            <div style={{ display: 'flex', gap: '0.3rem', flexWrap: 'wrap' }}>
                                                                                {(host.audit_data?.expert?.active_services || []).length > 0 ? host.audit_data.expert.active_services.map((s, sidx) => (
                                                                                    <span key={sidx} style={{ fontSize: '0.6rem', padding: '0.1rem 0.4rem', border: '1px solid var(--border)', borderRadius: '4px', opacity: 0.8 }}>{s}</span>
                                                                                )) : <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>Baseline services only</span>}
                                                                            </div>
                                                                        </div>
                                                                    </div>
                                                                </div>

                                                                {/* Column 3: Telemetry & Process List */}
                                                                <div>
                                                                    <div style={{ borderBottom: '1px solid var(--border)', paddingBottom: '0.5rem', marginBottom: '1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                                                                        <Activity size={14} color="var(--primary)" />
                                                                        <span style={{ fontWeight: '700', fontSize: '0.8rem', textTransform: 'uppercase' }}>Process Telemetry</span>
                                                                    </div>
                                                                    <div style={{ background: 'rgba(0,0,0,0.2)', padding: '0.8rem', borderRadius: '6px', border: '1px solid var(--border)' }}>
                                                                        <pre style={{ margin: 0, fontSize: '0.65rem', color: 'var(--text-secondary)', fontFamily: 'monospace', overflowX: 'auto', whiteSpace: 'pre-wrap' }}>
                                                                            {host.audit_data.expert?.top_processes || "No process telemetry available for this asset."}
                                                                        </pre>
                                                                    </div>
                                                                </div>

                                                                {/* Column 4: Compliance & Regulatory (New) */}
                                                                <div>
                                                                    <div style={{ borderBottom: '1px solid var(--border)', paddingBottom: '0.5rem', marginBottom: '1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                                                                        <Shield size={14} color="#10b981" />
                                                                        <span style={{ fontWeight: '700', fontSize: '0.8rem', textTransform: 'uppercase', color: '#10b981' }}>Regulatory Alignment</span>
                                                                    </div>
                                                                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                                                                        {host.compliance_labels && host.compliance_labels.length > 0 ? host.compliance_labels.map((label, lidx) => (
                                                                            <div key={lidx} style={{
                                                                                fontSize: '0.7rem',
                                                                                padding: '0.5rem',
                                                                                borderRadius: '6px',
                                                                                background: 'rgba(16, 185, 129, 0.05)',
                                                                                border: '1px solid rgba(16, 185, 129, 0.1)',
                                                                                color: 'var(--text-secondary)'
                                                                            }}>
                                                                                <span style={{ color: '#10b981', fontWeight: '800', marginRight: '0.5rem' }}>{label.split(':')[0]}</span>
                                                                                {label.split(':')[1]}
                                                                            </div>
                                                                        )) : (
                                                                            <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', fontStyle: 'italic', padding: '0.5rem' }}>
                                                                                No specific compliance violations mapped for this asset's current state.
                                                                            </div>
                                                                        )}
                                                                    </div>
                                                                </div>
                                                            </div>
                                                        </td>
                                                    </tr>
                                                )}
                                            </React.Fragment>
                                        );
                                    })}
                                </React.Fragment>
                            )) : (
                                <tr>
                                    <td colSpan="7" style={{ textAlign: 'center', padding: '6rem', color: 'var(--text-secondary)' }}>
                                        <div style={{ fontSize: '2rem', marginBottom: '1rem' }}><Layers size={48} opacity={0.2} style={{ margin: '0 auto' }} /></div>
                                        No infrastructure records found matching criteria.
                                    </td>
                                </tr>
                            )}
                        </tbody>

                    </table>
                </div>
            )
            }

            <style>{`
                .port-chip {
                    display: flex;
                    align-items: center;
                    background: rgba(255, 255, 255, 0.03);
                    border: 1px solid var(--border);
                    border-radius: 6px;
                    overflow: hidden;
                    font-size: 0.7rem;
                    transition: all 0.2s;
                }
                .port-chip:hover {
                    border-color: var(--primary);
                    background: rgba(56, 189, 248, 0.05);
                }
                .port-num {
                    background: rgba(255, 255, 255, 0.07);
                    padding: 0.2rem 0.4rem;
                    font-weight: 700;
                    color: var(--primary);
                    border-right: 1px solid var(--border);
                }
                .port-svc {
                    padding: 0.2rem 0.5rem;
                    color: var(--text-secondary);
                    max-width: 120px;
                    white-space: nowrap;
                    overflow: hidden;
                    text-overflow: ellipsis;
                }
                .spin-icon {
                    animation: spin 1s linear infinite;
                }
            `}</style>
        </div >
    );
};

export default HostsInventory;
