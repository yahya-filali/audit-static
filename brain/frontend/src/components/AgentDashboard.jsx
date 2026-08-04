import React, { useState, useEffect } from 'react';
import { Radio, Activity, Cpu, Trash2, RefreshCw, Server, Search, ChevronDown } from 'lucide-react';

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
                <ChevronDown size={14} style={{ color: 'var(--text-muted)', transition: 'transform 0.2s', transform: isOpen ? 'rotate(180deg)' : 'rotate(0)' }} />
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

const AgentDashboard = () => {
    const [agents, setAgents] = useState([]);
    const [loading, setLoading] = useState(true);
    const [searchQuery, setSearchQuery] = useState('');
    const [statusFilter, setStatusFilter] = useState('all');

    useEffect(() => {
        fetchAgents();
        const interval = setInterval(fetchAgents, 10000);
        return () => clearInterval(interval);
    }, []);

    const fetchAgents = async () => {
        try {
            const res = await fetch(`${API_BASE}/agents`);
            if (!res.ok) throw new Error(`Fetch failed: ${res.status}`);
            const data = await res.json();
            setAgents(Array.isArray(data) ? data : []);
        } catch {
            console.error("Agent telemetry failure");
        } finally {
            setLoading(false);
        }
    };

    const deleteAgent = async (agentId) => {
        if (!confirm("Terminate and deregister this remote agent?")) return;
        try {
            const res = await fetch(`${API_BASE}/agents/${agentId}`, { method: 'DELETE' });
            if (res.ok) fetchAgents();
        } catch {
            alert("Administrative override failed");
        }
    };

    const formatUptime = (seconds) => {
        if (!seconds) return "N/A";
        const d = Math.floor(seconds / (3600 * 24));
        const h = Math.floor((seconds % (3600 * 24)) / 3600);
        const m = Math.floor((seconds % 3600) / 60);
        if (d > 0) return `${d}d ${h}h`;
        if (h > 0) return `${h}h ${m}m`;
        return `${m}m`;
    };

    const filteredAgents = (agents || []).filter(agent => {
        const matchesSearch = !searchQuery ||
            (agent.hostname && agent.hostname.toLowerCase().includes(searchQuery.toLowerCase())) ||
            (agent.ip_address && agent.ip_address.includes(searchQuery)) ||
            (agent.os && agent.os.toLowerCase().includes(searchQuery.toLowerCase()));

        const matchesStatus = statusFilter === 'all' ||
            agent.status === statusFilter;

        return matchesSearch && matchesStatus;
    });

    return (
        <div className="agent-monitoring fade-in">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end', marginBottom: '1.5rem' }}>
                <div>
                    <h3 style={{ margin: 0, fontSize: '1.5rem', color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                        <Server size={24} color="var(--primary)" /> Remote Collector Fleet
                    </h3>
                    <p style={{ margin: '0.25rem 0 0', color: 'var(--text-muted)', fontSize: '0.85rem' }}>Real-time telemetry from active survey nodes</p>
                </div>
                <div style={{ display: 'flex', gap: '0.8rem' }}>
                    <div style={{ background: 'rgba(16, 185, 129, 0.05)', border: '1px solid rgba(16, 185, 129, 0.1)', padding: '0.6rem 1.2rem', borderRadius: '8px', display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                        <div style={{ width: '8px', height: '8px', borderRadius: '50%', background: '#10b981', boxShadow: '0 0 8px #10b981' }} />
                        <span style={{ fontSize: '0.8rem', fontWeight: '700', color: '#10b981' }}>{agents.filter(a => a.status === 'active').length} ONLINE</span>
                    </div>
                    <button className="btn btn-outline" onClick={() => fetchAgents()} style={{ padding: '0.6rem 1.2rem', gap: '0.6rem' }}>
                        <Radio size={18} /> Re-probe Fleet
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
                        placeholder="Search hostname, IP, or OS..."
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
                        { value: 'active', label: 'Active Only' },
                        { value: 'offline', label: 'Offline Only' }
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

            {loading && agents.length === 0 ? (
                <div style={{ textAlign: 'center', padding: '8rem 0' }}>
                    <div className="spinner" style={{ margin: '0 auto 1.5rem' }} />
                    <p style={{ color: 'var(--text-secondary)' }}>Establishing secure link to agents...</p>
                </div>
            ) : (
                <div className="glass-panel" style={{ overflow: 'hidden' }}>
                    <table className="audit-table">
                        <thead>
                            <tr>
                                <th><div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}><Server size={14} /> Node Identity</div></th>
                                <th>Network Location</th>
                                <th>Uptime & Load</th>
                                <th><div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}><Activity size={14} /> Connectivity</div></th>
                                <th>Resource Telemetry</th>
                                <th>Terminal Control</th>
                            </tr>
                        </thead>
                        <tbody>
                            {filteredAgents.length > 0 ? filteredAgents.map((agent) => {
                                const lastHeartbeatAt = new Date(agent.last_heartbeat);
                                const isStale = (new Date() - lastHeartbeatAt) > 60000;
                                const rowStyle = {
                                    background: agent.status === 'offline' ? 'rgba(239, 68, 68, 0.02)' : isStale ? 'rgba(250, 204, 21, 0.08)' : ''
                                };

                                return (
                                    <React.Fragment key={agent.agent_id}>
                                        <tr style={rowStyle}>
                                            <td>
                                                <div style={{ fontWeight: '600', color: 'var(--text-primary)' }}>{agent.hostname}</div>
                                                <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>{agent.os} {agent.machine}</div>
                                            </td>
                                            <td style={{ fontFamily: 'monospace', fontSize: '0.85rem' }}>{agent.ip_address}</td>
                                            <td>
                                                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.2rem' }}>
                                                    <span style={{ fontSize: '0.8rem', fontWeight: '600' }}>{formatUptime(agent.system_info?.system?.uptime_seconds)}</span>
                                                    <span style={{ fontSize: '0.65rem', color: 'var(--text-muted)' }}>{agent.system_info?.system?.process_count || 0} active processes</span>
                                                </div>
                                            </td>
                                            <td>
                                                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.3rem' }}>
                                                    <span className={`status-badge ${agent.status === 'active' ? 'status-up' : 'status-down'}`}>
                                                        {agent.status === 'active' ? 'PULSE OK' : 'OFFLINE'}
                                                    </span>
                                                    <span style={{ fontSize: '0.65rem', color: 'var(--text-muted)', textAlign: 'center' }}>
                                                        {lastHeartbeatAt.toLocaleTimeString()}
                                                    </span>
                                                </div>
                                            </td>
                                            <td>
                                                <div style={{ fontSize: '0.8rem', color: 'var(--text-primary)' }}>
                                                    {agent.system_info?.cpu_percent !== undefined ? (
                                                        <div style={{ display: 'flex', gap: '1rem' }}>
                                                            <div>
                                                                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.65rem', marginBottom: '0.2rem' }}>
                                                                    <span>CPU</span>
                                                                    <span>{agent.system_info.cpu_percent}%</span>
                                                                </div>
                                                                <div style={{ width: '60px', height: '3px', background: 'rgba(255,255,255,0.05)', borderRadius: '2px' }}>
                                                                    <div style={{ width: `${agent.system_info.cpu_percent}%`, height: '100%', background: agent.system_info.cpu_percent > 80 ? 'var(--danger)' : 'var(--primary)', boxShadow: agent.system_info.cpu_percent > 80 ? '0 0 5px var(--danger)' : '0 0 5px var(--primary-glow)' }} />
                                                                </div>
                                                            </div>
                                                            <div>
                                                                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.65rem', marginBottom: '0.2rem' }}>
                                                                    <span>RAM</span>
                                                                    <span>{agent.system_info.memory?.percent}%</span>
                                                                </div>
                                                                <div style={{ width: '60px', height: '3px', background: 'rgba(255,255,255,0.05)', borderRadius: '2px' }}>
                                                                    <div style={{ width: `${agent.system_info.memory?.percent}%`, height: '100%', background: agent.system_info.memory?.percent > 85 ? 'var(--warning)' : 'var(--primary)', boxShadow: agent.system_info.memory?.percent > 85 ? '0 0 5px var(--warning)' : '0 0 5px var(--primary-glow)' }} />
                                                                </div>
                                                            </div>
                                                        </div>
                                                    ) : <span style={{ opacity: 0.3 }}>Establishing telemetry link...</span>}
                                                </div>
                                            </td>
                                            <td>
                                                <button
                                                    className="btn"
                                                    onClick={() => deleteAgent(agent.agent_id)}
                                                    style={{
                                                        padding: '0.4rem 0.8rem',
                                                        background: 'transparent',
                                                        border: '1px solid rgba(239, 68, 68, 0.2)',
                                                        color: 'var(--danger)',
                                                        fontSize: '0.75rem',
                                                        fontWeight: '600',
                                                        display: 'flex',
                                                        alignItems: 'center',
                                                        gap: '0.4rem'
                                                    }}
                                                >
                                                    <Trash2 size={12} /> DECOMMISSION
                                                </button>
                                            </td>
                                        </tr>
                                        {agent.system_info?.features && (
                                            <tr key={`${agent.agent_id}-details`} style={{ background: 'rgba(255,255,255,0.01)' }}>
                                                <td colSpan="6" style={{ padding: '0.8rem 1.5rem', borderTop: 'none' }}>
                                                    <div style={{ display: 'flex', gap: '2rem', fontSize: '0.7rem' }}>
                                                        <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'center' }}>
                                                            <span style={{ color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.05em' }}>Capabilities:</span>
                                                            {Object.entries(agent.system_info.features).map(([f, active]) => (
                                                                <span key={f} style={{
                                                                    color: active ? '#10b981' : 'var(--text-muted)',
                                                                    background: active ? 'rgba(16, 185, 129, 0.05)' : 'transparent',
                                                                    padding: '0.1rem 0.4rem',
                                                                    borderRadius: '4px',
                                                                    border: active ? '1px solid rgba(16, 185, 129, 0.2)' : '1px solid var(--border)',
                                                                    fontWeight: active ? '700' : '400',
                                                                    opacity: active ? 1 : 0.3
                                                                }}>
                                                                    {f.toUpperCase()}
                                                                </span>
                                                            ))}
                                                        </div>
                                                        <div style={{ marginLeft: 'auto', display: 'flex', gap: '1.5rem' }}>
                                                            <span style={{ color: 'var(--text-muted)' }}>Storage Expanse: <b style={{ color: 'var(--text-primary)' }}>{agent.system_info.disk?.percent}% used</b></span>
                                                            <span style={{ color: 'var(--text-muted)' }}>Runtime Authority: <b style={{ color: 'var(--text-primary)' }}>{(agent.system_info.system?.users || []).join(', ') || 'N/A'}</b></span>
                                                        </div>
                                                    </div>
                                                </td>
                                            </tr>
                                        )}
                                    </React.Fragment>
                                );
                            }) : (
                                <tr>
                                    <td colSpan="6" style={{ textAlign: 'center', padding: '5rem', color: 'var(--text-secondary)' }}>
                                        No authorized expansion agents detected in the environment.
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

export default AgentDashboard;
