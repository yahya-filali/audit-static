import React, { useState, useEffect } from 'react';
import { ShieldAlert, Target, TrendingUp, AlertTriangle, ShieldCheck, ArrowRight, FileDown, Terminal, Copy, Check, ChevronDown, ChevronUp, Search, Filter, Layers, AlertOctagon, Shield, Activity, Zap, Server } from 'lucide-react';
import { calculerDimensionnementExtension } from '../utils/extensionSizing';

const API_BASE = "http://localhost:8000/api/v1";

const TruncatedText = ({ text, limit = 120 }) => {
    const [expanded, setExpanded] = useState(false);
    if (!text) return null;
    if (text.length <= limit) return <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: '0.2rem', maxWidth: '300px' }}>{text}</div>;

    return (
        <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: '0.2rem', maxWidth: '300px', whiteSpace: 'pre-wrap' }}>
            {expanded ? text : `${text.substring(0, limit)}...`}
            <button
                onClick={() => setExpanded(!expanded)}
                style={{
                    background: 'none',
                    border: 'none',
                    color: 'var(--primary)',
                    fontSize: '0.7rem',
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
        </div>
    );
};

const BulletText = ({ text }) => {
    if (!text) return null;
    const lines = text.split('. ').filter(l => l.trim().length > 0);
    if (lines.length <= 1) return <div style={{ fontSize: '0.8rem', color: 'rgba(255,255,255,0.9)', lineHeight: '1.4' }}>{text}</div>;

    return (
        <ul style={{ margin: '0.4rem 0 0 0', paddingLeft: '1.2rem', listStyleType: 'square' }}>
            {lines.map((line, i) => (
                <li key={i} style={{ fontSize: '0.8rem', color: 'rgba(255,255,255,0.9)', marginBottom: '0.3rem', lineHeight: '1.4' }}>
                    {line.trim()}{!line.endsWith('.') && '.'}
                </li>
            ))}
        </ul>
    );
};

const ThreatIntelBadges = ({ issue }) => {
    if (!issue.in_kev && (!issue.epss_score || issue.epss_score === 0)) return null;

    const epssPercent = (issue.epss_score * 100).toFixed(1);
    const epssColor = issue.epss_score > 0.7 ? '#ef4444' : (issue.epss_score > 0.3 ? '#f59e0b' : '#10b981');

    return (
        <div style={{ display: 'flex', gap: '0.4rem', marginTop: '0.4rem', flexWrap: 'wrap' }}>
            {issue.in_kev && (
                <span style={{
                    fontSize: '0.6rem',
                    padding: '0.15rem 0.5rem',
                    borderRadius: '12px',
                    background: 'rgba(239, 68, 68, 0.1)',
                    color: '#ef4444',
                    border: '1px solid rgba(239, 68, 68, 0.3)',
                    fontWeight: '800',
                    letterSpacing: '0.02em',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.2rem'
                }}>
                    <ShieldAlert size={10} /> ACTIVELY EXPLOITED
                </span>
            )}
            {issue.epss_score > 0 && (
                <span title={`Percentile: ${(issue.epss_percentile * 100).toFixed(1)}%`} style={{
                    fontSize: '0.6rem',
                    padding: '0.15rem 0.5rem',
                    borderRadius: '12px',
                    background: `${epssColor}15`,
                    color: epssColor,
                    border: `1px solid ${epssColor}30`,
                    fontWeight: '800',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.2rem'
                }}>
                    <TrendingUp size={10} /> EPSS: {epssPercent}%
                </span>
            )}
        </div>
    );
};

const StructuredAdvisory = ({ data }) => {
    if (!data) return null;

    return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.2rem', width: '100%', padding: '0.5rem 0' }}>
            {/* Impact Section */}
            <div style={{ borderLeft: '3px solid #fca311', paddingLeft: '0.8rem' }}>
                <span style={{ fontSize: '0.65rem', fontWeight: '900', color: '#fca311', textTransform: 'uppercase', letterSpacing: '0.1em' }}>
                    Contextual Impact
                </span>
                <BulletText text={data.impact} />
            </div>

            {/* Path to Remediation */}
            <div style={{ background: 'rgba(56, 189, 248, 0.03)', padding: '1rem', borderRadius: '4px', borderLeft: '3px solid var(--primary)' }}>
                <span style={{ fontSize: '0.65rem', fontWeight: '900', color: 'var(--primary)', textTransform: 'uppercase', letterSpacing: '0.1em' }}>
                    Remediation Steps
                </span>
                <BulletText text={data.remediation} />
            </div>

            {/* Strategic Prevention */}
            <div style={{ background: 'rgba(16, 185, 129, 0.03)', padding: '1rem', borderRadius: '4px', borderLeft: '3px solid #10b981' }}>
                <span style={{ fontSize: '0.65rem', fontWeight: '900', color: '#10b981', textTransform: 'uppercase', letterSpacing: '0.1em' }}>
                    Preventive Strategy
                </span>
                <BulletText text={data.prevention} />
            </div>

            {/* Verification & References */}
            <div style={{ display: 'flex', gap: '2rem', padding: '0 0.8rem' }}>
                <div style={{ flex: 1 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', opacity: 0.6, marginBottom: '0.3rem' }}>
                        <Terminal size={12} />
                        <span style={{ fontSize: '0.65rem', fontWeight: '800', textTransform: 'uppercase' }}>Verification Check</span>
                    </div>
                    <code style={{ fontSize: '0.7rem', color: 'var(--primary)', background: 'rgba(0,0,0,0.2)', padding: '0.2rem 0.4rem', borderRadius: '2px' }}>
                        {data.verification}
                    </code>
                </div>
                {data.references && data.references.length > 0 && (
                    <div style={{ flex: 1 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', opacity: 0.6, marginBottom: '0.3rem' }}>
                            <FileDown size={12} />
                            <span style={{ fontSize: '0.65rem', fontWeight: '800', textTransform: 'uppercase' }}>Technical Refs</span>
                        </div>
                        <div style={{ display: 'flex', gap: '0.8rem', flexWrap: 'wrap' }}>
                            {data.references.map((ref, i) => (
                                <a key={i} href={ref} target="_blank" rel="noreferrer" style={{ fontSize: '0.7rem', color: 'var(--primary)', textDecoration: 'none', fontWeight: '600', borderBottom: '1px solid currentColor' }}>
                                    DOCS-{i + 1}
                                </a>
                            ))}
                        </div>
                    </div>
                )}
            </div>
        </div>
    );
};

const IssueGroup = ({ issue, executingFix, fixResults, runFix, copied, setCopied }) => {
    const [isExpanded, setIsExpanded] = useState(false);
    const severity = (issue.severity || 'low').toLowerCase();
    const sevColor = severity === 'critical' ? '#ef4444'
        : severity === 'high' ? '#f97316'
            : severity === 'medium' ? '#f59e0b'
                : '#10b981';

    return (
        <div style={{
            background: 'rgba(255, 255, 255, 0.02)',
            border: `1px solid ${isExpanded ? 'var(--primary)' : 'var(--border)'}`,
            borderRadius: '6px',
            overflow: 'hidden',
            marginBottom: '0.8rem',
            transition: 'all 0.2s ease'
        }}>
            <div
                onClick={() => setIsExpanded(!isExpanded)}
                style={{
                    padding: '1rem 1.2rem',
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '1.2rem',
                    background: isExpanded ? 'rgba(56, 189, 248, 0.05)' : 'transparent'
                }}
            >
                <div style={{
                    minWidth: '70px',
                    padding: '0.2rem 0.6rem',
                    borderRadius: '4px',
                    fontSize: '0.65rem',
                    fontWeight: '900',
                    textAlign: 'center',
                    background: `${sevColor}20`,
                    color: sevColor,
                    border: `1px solid ${sevColor}40`,
                    textTransform: 'uppercase'
                }}>
                    {severity}
                </div>

                <div style={{ flex: 1 }}>
                    <div style={{ fontSize: '0.9rem', fontWeight: '800', color: 'var(--text-primary)' }}>{issue.title}</div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.8rem', marginTop: '0.3rem' }}>
                        <span style={{ fontSize: '0.65rem', fontWeight: '700', color: 'var(--primary)', background: 'rgba(56, 189, 248, 0.1)', padding: '0.1rem 0.4rem', borderRadius: '4px' }}>
                            {issue.category?.toUpperCase() || 'NET'}
                        </span>
                        <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>Port: {issue.port || 'N/A'}</span>
                    </div>
                </div>

                {isExpanded ? <ChevronUp size={16} style={{ opacity: 0.5 }} /> : <ChevronDown size={16} style={{ opacity: 0.5 }} />}
            </div>

            {isExpanded && (
                <div style={{ padding: '1.5rem', borderTop: '1px solid var(--border)', background: 'rgba(0,0,0,0.1)' }}>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 350px', gap: '2rem' }}>
                        <div>
                            <div style={{ fontSize: '0.7rem', fontWeight: '800', opacity: 0.5, textTransform: 'uppercase', marginBottom: '0.5rem' }}>Description</div>
                            <div style={{ fontSize: '0.85rem', color: 'var(--text-muted)', lineHeight: '1.6', marginBottom: '1.5rem' }}>{issue.description}</div>

                            <ThreatIntelBadges issue={issue} />

                            <div style={{ marginTop: '1.5rem' }}>
                                {issue.structured_recommendation ? (
                                    <StructuredAdvisory data={issue.structured_recommendation} />
                                ) : (
                                    <ParsedRecommendation text={issue.recommendation} />
                                )}
                            </div>
                        </div>

                        <div>
                            {issue.fix_command && (
                                <div style={{ position: 'sticky', top: '20px' }}>
                                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.8rem' }}>
                                        <Zap size={14} style={{ color: 'var(--primary)' }} />
                                        <span style={{ fontSize: '0.75rem', fontWeight: '800', textTransform: 'uppercase' }}>Rapid Remediation</span>
                                    </div>

                                    <div className="fix-console" style={{ border: '1px solid var(--border)', borderRadius: '6px', overflow: 'hidden' }}>
                                        <div className="fix-header" style={{ background: 'var(--border)', padding: '0.6rem 1rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                                            <span style={{ fontSize: '0.65rem', fontWeight: '900', opacity: 0.8 }}>TERMINAL OUTPUT</span>
                                            <button
                                                onClick={(e) => {
                                                    e.stopPropagation();
                                                    navigator.clipboard.writeText(issue.fix_command);
                                                    setCopied(true);
                                                    setTimeout(() => setCopied(false), 2000);
                                                }}
                                                style={{ background: 'none', border: 'none', color: 'var(--text-primary)', cursor: 'pointer' }}
                                            >
                                                {copied ? <Check size={14} /> : <Copy size={14} />}
                                            </button>
                                        </div>
                                        <div className="fix-body" style={{ background: '#0f172a', padding: '1.2rem', minHeight: '100px', maxHeight: '300px', overflowY: 'auto' }}>
                                            {fixResults[issue.originalIdx] ? (
                                                <pre style={{ margin: 0, color: '#10b981', fontSize: '0.75rem', whiteSpace: 'pre-wrap' }}>{fixResults[issue.originalIdx].output}</pre>
                                            ) : (
                                                <code style={{ color: '#94a3b8', fontSize: '0.75rem', lineHeight: '1.5' }}>{issue.fix_command}</code>
                                            )}
                                        </div>
                                        <div style={{ padding: '0.8rem', background: 'rgba(255,255,255,0.02)', borderTop: '1px solid var(--border)' }}>
                                            <button
                                                className="btn-primary"
                                                disabled={executingFix === issue.originalIdx}
                                                onClick={(e) => {
                                                    e.stopPropagation();
                                                    runFix(issue, issue.originalIdx);
                                                }}
                                                style={{ width: '100%', padding: '0.6rem', fontSize: '0.75rem', fontWeight: '800' }}
                                            >
                                                {executingFix === issue.originalIdx ? "EXECUTING REPAIR..." : "EXECUTE FIX COMMAND"}
                                            </button>
                                        </div>
                                    </div>
                                </div>
                            )}
                        </div>
                    </div>
                </div>
            )}
        </div>
    );
};

const HostCard = ({ host, hostname, issues, zone, runFix, fixResults, executingFix, copied, setCopied }) => {
    return (
        <div className="glass-panel" style={{ marginBottom: '2rem', padding: '0', overflow: 'hidden', border: '1px solid var(--border)' }}>
            <div style={{
                padding: '1.2rem 1.5rem',
                background: 'rgba(255,255,255,0.02)',
                borderBottom: '1px solid var(--border)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between'
            }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
                    <div style={{
                        width: '40px',
                        height: '40px',
                        borderRadius: '8px',
                        background: 'rgba(56, 189, 248, 0.1)',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                        color: 'var(--primary)',
                        border: '1px solid rgba(56, 189, 248, 0.2)'
                    }}>
                        <Server size={20} />
                    </div>
                    <div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.8rem' }}>
                            <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: '900', letterSpacing: '-0.02em' }}>{hostname || 'CORE_INFRA'}</h3>
                            <span style={{
                                fontSize: '0.65rem',
                                padding: '0.15rem 0.5rem',
                                borderRadius: '4px',
                                background: zone?.toLowerCase() === 'external' ? 'rgba(239, 68, 68, 0.1)' : 'rgba(252, 163, 17, 0.1)',
                                color: zone?.toLowerCase() === 'external' ? '#ef4444' : '#fca311',
                                border: `1px solid ${zone?.toLowerCase() === 'external' ? 'rgba(239, 68, 68, 0.2)' : 'rgba(252, 163, 17, 0.2)'}`,
                                fontWeight: '800'
                            }}>
                                {zone?.toUpperCase() || 'INTERNAL'} ZONE
                            </span>
                        </div>
                        <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)', fontFamily: 'monospace', marginTop: '0.1rem' }}>{host}</div>
                    </div>
                </div>

                <div style={{ textAlign: 'right' }}>
                    <div style={{ fontSize: '0.65rem', fontWeight: '800', opacity: 0.5, marginBottom: '0.3rem' }}>FINDINGS</div>
                    <div style={{ display: 'flex', gap: '0.5rem' }}>
                        {['critical', 'high', 'medium', 'low'].map(s => {
                            const count = issues.filter(i => (i.severity || 'low').toLowerCase() === s).length;
                            if (count === 0) return null;
                            const color = s === 'critical' ? '#ef4444'
                                : s === 'high' ? '#f97316'
                                    : s === 'medium' ? '#f59e0b'
                                        : '#10b981';
                            return (
                                <span key={s} style={{
                                    fontSize: '0.7rem',
                                    fontWeight: '900',
                                    color: color,
                                    background: `${color}15`,
                                    padding: '0.2rem 0.5rem',
                                    borderRadius: '4px',
                                    border: `1px solid ${color}30`
                                }}>
                                    {count} {s.toUpperCase()}
                                </span>
                            );
                        })}
                    </div>
                </div>
            </div>

            <div style={{ padding: '1.5rem' }}>
                {issues.map((issue, idx) => (
                    <IssueGroup
                        key={idx}
                        issue={issue}
                        runFix={runFix}
                        fixResults={fixResults}
                        executingFix={executingFix}
                        copied={copied}
                        setCopied={setCopied}
                    />
                ))}
            </div>
        </div>
    );
};

const ParsedRecommendation = ({ text }) => {
    if (!text) return null;

    const parts = text.split(/(\[Immediate:\]|\[Strategic:\])/g);

    return (
        <div style={{
            flex: 1,
            lineHeight: '1.6',
            overflowWrap: 'anywhere',
            wordBreak: 'break-word'
        }}>
            {parts.map((part, i) => {
                const isImmediate = part === '[Immediate:]';
                const isStrategic = part === '[Strategic:]';

                if (isImmediate || isStrategic) {
                    return (
                        <span key={i} style={{
                            color: isImmediate ? '#ef4444' : 'var(--primary)',
                            fontWeight: '800',
                            fontSize: '0.65rem',
                            letterSpacing: '0.05em',
                            display: 'block',
                            marginTop: isStrategic ? '0.6rem' : '0.2rem',
                            marginBottom: '0.1rem',
                            textTransform: 'uppercase'
                        }}>
                            {part.replace(/\[|\]|:/g, '')}
                        </span>
                    );
                }
                return <span key={i} style={{ opacity: part.trim() ? 1 : 0 }}>{part}</span>;
            })}
        </div>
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
        // Use click instead of mousedown to avoid race conditions with option clicks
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
                                // Use onMouseDown to ensure it fires before the outside-click listener triggers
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

const SecurityDashboard = () => {
    const [report, setReport] = useState(null);
    const [loading, setLoading] = useState(true);
    const [copied, setCopied] = useState(false);
    const [executingFix, setExecutingFix] = useState(null);
    const [fixResults, setFixResults] = useState({});
    const [searchQuery, setSearchQuery] = useState('');
    const [severityFilter, setSeverityFilter] = useState('all');
    const [categoryFilter, setCategoryFilter] = useState('all');
    
    // Extension Use Case state
    const [extensionData, setExtensionData] = useState(null);

    useEffect(() => {
        fetchReport();
        fetchExtensionData();
    }, []);

    const fetchExtensionData = async () => {
        try {
            const res = await fetch(`${API_BASE}/reports/extension_data`);
            const data = await res.json();
            if (!data.error) {
                const calculated = calculerDimensionnementExtension(data);
                setExtensionData(calculated);
            }
        } catch (e) {
            console.error("Extension data fetch failed", e);
        }
    };

    const fetchReport = async () => {
        setLoading(true);
        try {
            const res = await fetch(`${API_BASE}/reports/security`);
            const data = await res.json();
            setReport(data);
        } catch (e) {
            console.error("Risk assessment failure", e);
        } finally {
            setLoading(false);
        }
    };

    const downloadPDF = async () => {
        try {
            const res = await fetch(`${API_BASE}/reports/export/pdf`);
            if (res.ok) {
                const blob = await res.blob();
                const url = window.URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `security_audit_${new Date().toISOString().split('T')[0]}.pdf`;
                a.click();
            } else {
                alert("Failed to generate PDF report.");
            }
        } catch (e) {
            console.error("PDF generation error", e);
        }
    };

    const applyFix = async (issue, idx) => {
        if (!window.confirm(`Admin: Execute technical remediation on ${issue.host}?`)) return;

        setExecutingFix(idx);
        try {
            const res = await fetch(`${API_BASE}/remediate/apply`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    ip_address: issue.host,
                    command: issue.fix_command,
                    os_info: issue.os_info || "Linux"
                })
            });
            const data = await res.json();

            if (res.ok) {
                setFixResults(prev => ({ ...prev, [idx]: { status: data.status, output: data.output || data.message } }));
            } else {
                setFixResults(prev => ({ ...prev, [idx]: { status: 'error', output: data.detail || "Execution failed." } }));
            }
        } catch {
            setFixResults(prev => ({ ...prev, [idx]: { status: 'error', output: "Network error during execution." } }));
        } finally {
            setExecutingFix(null);
        }
    };


    if (loading) return (
        <div style={{ textAlign: 'center', padding: '10rem 0' }}>
            <div className="spinner" style={{ margin: '0 auto 1.5rem', width: '40px', height: '40px' }} />
            <p style={{ color: 'var(--text-secondary)', fontWeight: '600' }}>In-depth vulnerability analysis in progress...</p>
        </div>
    );

    if (!report) return <div className="card">Security Engine Unavailable</div>;

    // Backend provides risk_assessment object
    const risk = report.risk_assessment || { risk_score: 0, risk_level: 'low' };
    const isHighRisk = (risk.risk_score > 25 && risk.risk_level === 'HIGH') || risk.risk_level === 'CRITICAL';

    const filteredIssues = (report.issues || []).filter(issue => {
        const matchesSearch = !searchQuery ||
            issue.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
            (issue.host && issue.host.toLowerCase().includes(searchQuery.toLowerCase())) ||
            (issue.description && issue.description.toLowerCase().includes(searchQuery.toLowerCase()));

        const issueSev = (issue.severity || '').toLowerCase();
        const matchesSeverity = severityFilter === 'all' ||
            (severityFilter === 'high' ? (issueSev === 'high' || issueSev === 'critical') : issueSev === severityFilter);

        const issueCat = (issue.category || '').toLowerCase();
        const catFilterLow = categoryFilter.toLowerCase();

        // Smart mapping for categories
        let matchesCategory = categoryFilter === 'all' || issueCat === catFilterLow;

        if (!matchesCategory && categoryFilter !== 'all') {
            const isHyper = issue.service === "Hypervisor" || issue.service === "Storage";
            const isInsp = !isHyper && (issue.port === "Config" || issue.title.includes("Hidden") || issue.title.includes("Disk"));

            if (categoryFilter === 'Hypervisor') {
                matchesCategory = isHyper;
            } else if (categoryFilter === 'Inspector') {
                matchesCategory = isInsp;
            } else if (categoryFilter === 'Network') {
                matchesCategory = !isHyper && !isInsp;
            }
        }

        return matchesSearch && matchesSeverity && matchesCategory;
    });

    const groupedIssues = filteredIssues.reduce((acc, issue, originalIdx) => {
        const host = issue.host || 'CORE_INFRA';
        const issueWithIdx = { ...issue, originalIdx };
        if (!acc[host]) {
            acc[host] = {
                host,
                hostname: issue.hostname || "Unknown Node",
                zone: issue.context?.zone || "Internal",
                issues: []
            };
        }
        acc[host].issues.push(issueWithIdx);
        return acc;
    }, {});

    const sortedHosts = Object.values(groupedIssues).sort((a, b) => {
        const aMaxSev = a.issues.some(i => (i.severity || '').toLowerCase() === 'critical') ? 2 : (a.issues.some(i => (i.severity || '').toLowerCase() === 'high') ? 1 : 0);
        const bMaxSev = b.issues.some(i => (i.severity || '').toLowerCase() === 'critical') ? 2 : (b.issues.some(i => (i.severity || '').toLowerCase() === 'high') ? 1 : 0);
        return bMaxSev - aMaxSev;
    });

    return (
        <div className="security-hub fade-in">
            {/* High Level Risk Summary */}
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 2fr', gap: '2rem', marginBottom: '3rem' }}>
                <div className="card" style={{
                    display: 'flex',
                    flexDirection: 'column',
                    justifyContent: 'center',
                    textAlign: 'center',
                    background: isHighRisk ? 'linear-gradient(135deg, rgba(239, 68, 68, 0.05) 0%, rgba(245, 158, 11, 0.05) 100%)' : 'rgba(16, 185, 129, 0.05)',
                    border: `1px solid ${isHighRisk ? 'rgba(239, 68, 68, 0.25)' : 'rgba(16, 185, 129, 0.25)'}`
                }}>
                    <span style={{ fontSize: '0.75rem', fontWeight: '800', color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.15em' }}>Risk Indicator</span>
                    <div style={{ fontSize: '4.5rem', fontWeight: '900', margin: '0.5rem 0', color: isHighRisk ? 'var(--danger)' : 'var(--success)', letterSpacing: '-0.05em' }}>
                        {risk.risk_score}
                    </div>
                    <p style={{ margin: 0, fontSize: '0.9rem', fontWeight: '800', color: 'var(--text-primary)', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.6rem' }}>
                        {isHighRisk ? <AlertOctagon size={18} /> : <Shield size={18} />}
                        {(risk.risk_level || "low").toUpperCase()} POSTURE
                    </p>
                </div>

                <div className="card" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'center' }}>
                    <h3 style={{ marginTop: 0, marginBottom: '1.5rem', fontSize: '1rem', fontWeight: '800', display: 'flex', alignItems: 'center', gap: '0.5rem', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                        <Activity size={18} color="var(--primary)" /> Exposure Metrics
                    </h3>
                    <div style={{ display: 'flex', gap: '2.5rem', alignItems: 'center' }}>
                        <div style={{ flex: 1 }}>
                            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '0.6rem', fontSize: '0.8rem', fontWeight: '700' }}>
                                <span style={{ color: 'var(--text-muted)' }}>Security Findings</span>
                                <span>{report.issues_count || 0}</span>
                            </div>
                            <div style={{ width: '100%', height: '10px', backgroundColor: 'rgba(255, 255, 255, 0.05)', borderRadius: '2px', overflow: 'hidden' }}>
                                <div style={{ width: `${Math.min((report.issues_count || 0) * 10, 100)}%`, height: '100%', background: 'linear-gradient(to right, #f59e0b, #ef4444)' }} />
                            </div>
                        </div>
                        <div style={{ borderLeft: '1px solid var(--border)', paddingLeft: '2.5rem' }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', fontSize: '2.2rem', fontWeight: '900', color: 'var(--text-primary)', letterSpacing: '-0.02em' }}>
                                <Zap size={24} style={{ color: 'var(--primary)' }} /> {risk.total_issues || report.issues_count || 0}
                            </div>
                            <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', fontWeight: '800', textTransform: 'uppercase', letterSpacing: '0.1em' }}>Target Assets</div>
                        </div>
                    </div>
                </div>
            </div>

            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end', marginBottom: '1.5rem' }}>
                <h3 style={{ margin: 0, fontSize: '1.4rem', fontWeight: '900', display: 'flex', alignItems: 'center', gap: '0.75rem', letterSpacing: '-0.01em' }}>
                    Audit Findings
                </h3>
                <div style={{ display: 'flex', gap: '0.8rem' }}>
                    <button className="btn btn-primary" onClick={downloadPDF} style={{ padding: '0.65rem 1.4rem', gap: '0.7rem', fontWeight: '800' }}>
                        <FileDown size={18} /> GENERATE REPORT
                    </button>
                </div>
            </div>

            {/* Refined Filter Command Bar */}
            <div style={{
                marginBottom: '1.5rem',
                display: 'flex',
                alignItems: 'center',
                background: 'rgba(255, 255, 255, 0.02)',
                borderRadius: '6px',
                border: '1px solid var(--border)',
                height: '46px'
            }}>
                {/* Search Section */}
                <div style={{ display: 'flex', alignItems: 'center', flex: 1, padding: '0 1.2rem' }}>
                    <Search size={14} style={{ color: 'var(--text-muted)', marginRight: '1rem' }} />
                    <input
                        type="text"
                        placeholder="IP, Hostname, or Vulnerability Search..."
                        value={searchQuery}
                        onChange={(e) => setSearchQuery(e.target.value)}
                        style={{
                            width: '100%',
                            background: 'transparent',
                            border: 'none',
                            fontSize: '0.85rem',
                            fontWeight: '500',
                            color: 'var(--text-primary)',
                            padding: '10px 0'
                        }}
                    />
                </div>

                <div style={{ width: '1px', height: '26px', background: 'var(--border)' }}></div>

                {/* Severity Section */}
                <GlassDropdown
                    value={severityFilter}
                    onChange={setSeverityFilter}
                    icon={Filter}
                    minWidth="140px"
                    options={[
                        { value: 'all', label: 'ANY SEVERITY' },
                        { value: 'critical', label: 'CRITICAL' },
                        { value: 'high', label: 'HIGH' },
                        { value: 'medium', label: 'MEDIUM' },
                        { value: 'low', label: 'LOW' }
                    ]}
                />

                <div style={{ width: '1px', height: '26px', background: 'var(--border)' }}></div>

                {/* Category Section */}
                <GlassDropdown
                    value={categoryFilter}
                    onChange={setCategoryFilter}
                    icon={Server}
                    minWidth="160px"
                    options={[
                        { value: 'all', label: 'ANY DOMAIN' },
                        { value: 'Network', label: 'NETWORK' },
                        { value: 'Inspector', label: 'SYSTEM' },
                        { value: 'Hypervisor', label: 'FABRIC' }
                    ]}
                />

                {(searchQuery || severityFilter !== 'all' || categoryFilter !== 'all') && (
                    <>
                        <div style={{ width: '1px', height: '26px', background: 'var(--border)' }}></div>
                        <button
                            onClick={() => { setSearchQuery(''); setSeverityFilter('all'); setCategoryFilter('all'); }}
                            style={{
                                background: 'transparent',
                                color: '#ef4444',
                                border: 'none',
                                padding: '0 1.25rem',
                                height: '100%',
                                borderTopRightRadius: '6px',
                                borderBottomRightRadius: '6px',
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

            <div style={{ paddingBottom: '4rem' }}>
                {sortedHosts.length > 0 ? (
                    sortedHosts.map((hostData, hidx) => (
                        <HostCard
                            key={hidx}
                            {...hostData}
                            executingFix={executingFix}
                            fixResults={fixResults}
                            runFix={applyFix}
                            copied={copied}
                            setCopied={setCopied}
                        />
                    ))
                ) : (
                    <div className="glass-panel" style={{ textAlign: 'center', padding: '5rem 0', border: '1px dashed var(--border)' }}>
                        <div style={{ opacity: 0.3, marginBottom: '1.5rem' }}>
                            <ShieldAlert size={60} style={{ margin: '0 auto' }} />
                        </div>
                        <h3 style={{ fontWeight: '800', fontSize: '1.4rem' }}>Zero Findings</h3>
                        <p style={{ color: 'var(--text-muted)' }}>No vulnerabilities matched your current filter criteria.</p>
                        <button
                            className="btn-secondary"
                            style={{ marginTop: '1.5rem' }}
                            onClick={() => { setSearchQuery(''); setSeverityFilter('all'); setCategoryFilter('all'); }}
                        >
                            CLEAR FILTERS
                        </button>
                    </div>
                )}
            </div>

            {extensionData && (
                <div style={{ marginBottom: '3rem', marginTop: '2rem' }}>
                    <h3 style={{ margin: '0 0 1.5rem', fontSize: '1.4rem', fontWeight: '900', display: 'flex', alignItems: 'center', gap: '0.75rem', letterSpacing: '-0.01em' }}>
                        <Server size={24} style={{ color: 'var(--primary)' }} /> Infrastructure Size Recommendations
                    </h3>
                    <p style={{ color: 'var(--text-muted)', fontSize: '0.85rem', marginBottom: '2rem' }}>Automated resource analysis powered by App1 Datacenter Sizing Extension Use Case.</p>
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: '1.5rem' }}>
                        {['cpu', 'ram', 'storage'].map(res => {
                            if (!extensionData[res]) return null;
                            return (
                            <div key={res} className="glass-panel" style={{ padding: '1.5rem', border: '1px solid var(--border)' }}>
                                <div style={{ fontSize: '0.9rem', fontWeight: '900', textTransform: 'uppercase', marginBottom: '1.5rem', color: 'var(--text-secondary)' }}>{res}</div>
                                
                                <div style={{ marginBottom: '1.5rem', padding: '1rem', background: 'rgba(255,255,255,0.02)', borderRadius: '6px' }}>
                                    <div style={{ fontSize: '0.7rem', fontWeight: '800', textTransform: 'uppercase', color: 'var(--text-muted)', marginBottom: '0.4rem' }}>Global Cluster Status</div>
                                    <div style={{
                                        fontSize: '1rem', fontWeight: '900',
                                        color: extensionData[res].globalComparison.status === 'Extension Needed' ? '#ef4444' : (extensionData[res].globalComparison.status === 'Optimization Possible' ? '#f59e0b' : (extensionData[res].globalComparison.status === 'Data Unavailable' ? '#64748b' : '#10b981'))
                                    }}>
                                        {extensionData[res].globalComparison.status}
                                    </div>
                                    {extensionData[res].globalComparison.recommendedAdditional > 0 && (
                                        <div style={{ fontSize: '0.75rem', color: '#ef4444', marginTop: '0.3rem', fontWeight: '800' }}>
                                            + {Math.ceil(extensionData[res].globalComparison.recommendedAdditional)} ADDITION REQUIRED
                                        </div>
                                    )}
                                </div>
                                
                                <div style={{ fontSize: '0.75rem', fontWeight: '800', textTransform: 'uppercase', marginBottom: '0.8rem', color: 'var(--text-muted)' }}>VM Level Analysis</div>
                                <div style={{ maxHeight: '200px', overflowY: 'auto', paddingRight: '0.5rem' }}>
                                {extensionData[res].vms.map((vm, i) => (
                                    <div key={i} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '0.75rem', padding: '0.6rem 0', borderBottom: '1px dotted rgba(255,255,255,0.1)' }}>
                                        <span style={{ fontWeight: '600' }}>VM-{i}</span>
                                        <span style={{ 
                                            color: vm.state === 'Healthy' ? '#10b981' : (vm.state === 'Data Unavailable' ? '#64748b' : (vm.state === 'Need Optimization' || vm.state.includes('Warning') ? '#f59e0b' : '#ef4444')),
                                            fontWeight: '800', background: 'rgba(0,0,0,0.2)', padding: '0.2rem 0.6rem', borderRadius: '12px'
                                        }}>
                                            {vm.state} {vm.utilization === 'Unknown' ? '' : `(${Math.round(vm.utilization)}%)`}
                                        </span>
                                    </div>
                                ))}
                                </div>
                            </div>
                        )})}
                    </div>
                </div>
            )}

            <style>{`
                .port-label {
                    background: rgba(255, 255, 255, 0.05);
                    padding: 0.2rem 0.5rem;
                    border-radius: 4px;
                    font-size: 0.75rem;
                    font-weight: 700;
                    color: var(--text-primary);
                    border: 1px solid var(--border);
                }
                .btn-show-fix {
                    display: inline-flex;
                    align-items: center;
                    gap: 0.4rem;
                    background: rgba(16, 185, 129, 0.1);
                    color: var(--success);
                    border: 1px solid rgba(16, 185, 129, 0.2);
                    padding: 0.3rem 0.6rem;
                    border-radius: 4px;
                    font-size: 0.7rem;
                    font-weight: 700;
                    cursor: pointer;
                    transition: all 0.2s;
                }
                .btn-show-fix:hover {
                    background: rgba(16, 185, 129, 0.2);
                }
                .fix-console {
                    background: #0f172a;
                    border: 1px solid #1e293b;
                    border-radius: 6px;
                    overflow: hidden;
                    margin-top: 0.5rem;
                }
                .fix-header {
                    background: #1e293b;
                    padding: 0.4rem 0.75rem;
                    display: flex;
                    justify-content: space-between;
                    align-items: center;
                    font-size: 0.65rem;
                    font-weight: 700;
                    color: var(--text-muted);
                    text-transform: uppercase;
                }
                .fix-header button {
                    background: none;
                    border: none;
                    color: var(--text-muted);
                    cursor: pointer;
                }
                .fix-header button:hover {
                    color: var(--text-primary);
                }
                .fix-body {
                    display: block;
                    padding: 0.75rem;
                    font-family: 'JetBrains Mono', 'Fira Code', monospace;
                    font-size: 0.8rem;
                    color: #38bdf8;
                    white-space: pre-wrap;
                    line-height: 1.5;
                }
                .btn-run-fix {
                    display: block;
                    width: 100%;
                    padding: 0.6rem;
                    background: var(--success);
                    color: white;
                    border: none;
                    font-size: 0.75rem;
                    font-weight: 700;
                    cursor: pointer;
                    transition: all 0.2s;
                    border-top: 1px solid #1e293b;
                }
                .btn-run-fix:hover:not(:disabled) {
                    filter: brightness(1.1);
                }
                .btn-run-fix:disabled {
                    background: #1e293b;
                    color: var(--text-muted);
                    cursor: not-allowed;
                }
                .btn-close-fix {
                    display: block;
                    width: 100%;
                    padding: 0.4rem;
                    background: rgba(255,255,255,0.02);
                    border: none;
                    border-top: 1px solid #1e293b;
                    color: var(--text-muted);
                    font-size: 0.65rem;
                    font-weight: 700;
                    cursor: pointer;
                }
                .btn-close-fix:hover {
                    background: rgba(255,255,255,0.05);
                    color: var(--text-primary);
                }
            `}</style>
        </div>
    );
};

export default SecurityDashboard;
