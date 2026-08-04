import React, { useState } from 'react';
import { ShieldCheck, Mail, Lock, User, ArrowRight, AlertCircle } from 'lucide-react';

const API_BASE = import.meta.env.VITE_API_BASE || (import.meta.env.DEV ? "http://localhost:8000/api/v1" : "");

const Login = ({ onLoginSuccess }) => {
    const [isRegister, setIsRegister] = useState(false);
    const [username, setUsername] = useState('');
    const [email, setEmail] = useState('');
    const [password, setPassword] = useState('');
    const [confirmPassword, setConfirmPassword] = useState('');
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState('');

    const handleSubmit = async (e) => {
        e.preventDefault();
        setLoading(true);
        setError('');

        if (isRegister) {
            if (password.length < 6) {
                setError('Password must be at least 6 characters');
                setLoading(false);
                return;
            }
            if (password.length > 72) {
                setError('Password exceeds maximum length (72)');
                setLoading(false);
                return;
            }
            if (password !== confirmPassword) {
                setError('Passwords do not match');
                setLoading(false);
                return;
            }
        }

        const endpoint = isRegister ? '/auth/register' : '/auth/login';
        const body = isRegister
            ? { username, email, password }
            : { username, password };

        if (!API_BASE) {
            setError('API base URL is not configured. Please set VITE_API_BASE in production.');
            setLoading(false);
            return;
        }

        try {
            const res = await fetch(`${API_BASE}${endpoint}`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(body)
            });

            const data = await res.json();
            if (!res.ok) throw new Error(data.detail || 'Authentication failed');

            if (isRegister) {
                setIsRegister(false);
                alert("Account successfully created. Please log in.");
            } else {
                localStorage.setItem('token', data.access_token);
                localStorage.setItem('username', username);
                onLoginSuccess(data);
            }
        } catch (e) {
            setError(e.message);
        } finally {
            setLoading(false);
        }
    };

    return (
        <div className="login-viewport">
            <div className="login-card-container fade-in">
                <div style={{ textAlign: 'center', marginBottom: '3rem' }}>
                    <div className="brand-logo">
                        <ShieldCheck size={48} color="var(--primary)" style={{ filter: 'drop-shadow(0 0 12px var(--primary-glow))' }} />
                    </div>
                    <h1 style={{ fontSize: '2.25rem', margin: '1rem 0 0.5rem', letterSpacing: '-0.03em' }}>
                        {isRegister ? 'Create Account' : 'Welcome Back'}
                    </h1>
                    <p style={{ color: 'var(--text-secondary)', fontSize: '0.95rem' }}>
                        {isRegister ? 'Join the next generation of security auditing' : 'Enter your credentials to access the console'}
                    </p>
                </div>

                <form onSubmit={handleSubmit}>
                    <div className="input-field">
                        <label>Username</label>
                        <div style={{ position: 'relative' }}>
                            <User size={16} color="var(--text-muted)" style={{ position: 'absolute', left: '1rem', top: '50%', transform: 'translateY(-50%)' }} />
                            <input
                                type="text"
                                value={username}
                                onChange={(e) => setUsername(e.target.value)}
                                placeholder="j.smith"
                                style={{ paddingLeft: '2.8rem' }}
                                required
                            />
                        </div>
                    </div>

                    {isRegister && (
                        <div className="input-field">
                            <label>Professional Email</label>
                            <div style={{ position: 'relative' }}>
                                <Mail size={16} color="var(--text-muted)" style={{ position: 'absolute', left: '1rem', top: '50%', transform: 'translateY(-50%)' }} />
                                <input
                                    type="email"
                                    value={email}
                                    onChange={(e) => setEmail(e.target.value)}
                                    placeholder="name@company.com"
                                    style={{ paddingLeft: '2.8rem' }}
                                    required
                                />
                            </div>
                        </div>
                    )}

                    <div className="input-field">
                        <label>Security Password</label>
                        <div style={{ position: 'relative' }}>
                            <Lock size={16} color="var(--text-muted)" style={{ position: 'absolute', left: '1rem', top: '50%', transform: 'translateY(-50%)' }} />
                            <input
                                type="password"
                                value={password}
                                onChange={(e) => setPassword(e.target.value)}
                                placeholder="••••••••"
                                style={{ paddingLeft: '2.8rem' }}
                                required
                            />
                        </div>
                    </div>

                    {isRegister && (
                        <div className="input-field">
                            <label>Confirm Password</label>
                            <div style={{ position: 'relative' }}>
                                <Lock size={16} color="var(--text-muted)" style={{ position: 'absolute', left: '1rem', top: '50%', transform: 'translateY(-50%)' }} />
                                <input
                                    type="password"
                                    value={confirmPassword}
                                    onChange={(e) => setConfirmPassword(e.target.value)}
                                    placeholder="••••••••"
                                    style={{ paddingLeft: '2.8rem' }}
                                    required
                                />
                            </div>
                        </div>
                    )}

                    {error && (
                        <div className="auth-error">
                            <AlertCircle size={18} /> {error}
                        </div>
                    )}

                    <button
                        type="submit"
                        className="btn btn-primary"
                        style={{ width: '100%', height: '52px', justifyContent: 'center', marginTop: '1rem' }}
                        disabled={loading}
                    >
                        {loading ? <div className="spinner" style={{ borderTopColor: '#000' }} /> : (
                            <>
                                {isRegister ? 'Establish Account' : 'Authenticate'}
                                <ArrowRight size={18} />
                            </>
                        )}
                    </button>
                </form>

                <div className="login-footer">
                    <span>{isRegister ? 'Already verified?' : 'Need access?'}</span>
                    <button onClick={() => setIsRegister(!isRegister)}>
                        {isRegister ? 'Sign In' : 'Request Registry'}
                    </button>
                </div>
            </div>

            <style>{`
                .login-viewport {
                    position: fixed;
                    inset: 0;
                    display: flex;
                    align-items: center;
                    justify-content: center;
                    background: radial-gradient(circle at top right, rgba(56, 189, 248, 0.08), transparent), 
                                radial-gradient(circle at bottom left, rgba(129, 140, 248, 0.08), transparent),
                                var(--bg-dark);
                    z-index: 1000;
                }
                .login-card-container {
                    width: 100%;
                    max-width: 440px;
                    padding: 3.5rem;
                    background: var(--bg-card);
                    border: 1px solid var(--border);
                    border-radius: 24px;
                    box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.5);
                }
                .brand-logo {
                    display: flex;
                    justify-content: center;
                }
                .input-field {
                    margin-bottom: 1.5rem;
                }
                .input-field label {
                    display: block;
                    margin-bottom: 0.6rem;
                    font-size: 0.8rem;
                    font-weight: 600;
                    text-transform: uppercase;
                    letter-spacing: 0.05em;
                    color: var(--text-muted);
                }
                .input-field input {
                    width: 100%;
                    background: rgba(255, 255, 255, 0.02);
                    border-radius: 12px;
                    box-sizing: border-box;
                }
                .auth-error {
                    background: rgba(239, 68, 68, 0.1);
                    color: var(--danger);
                    padding: 0.75rem 1rem;
                    border-radius: 10px;
                    font-size: 0.85rem;
                    margin-bottom: 1.5rem;
                    display: flex;
                    align-items: center;
                    gap: 0.5rem;
                    border: 1px solid rgba(239, 68, 68, 0.2);
                }
                .login-footer {
                    margin-top: 2rem;
                    text-align: center;
                    font-size: 0.9rem;
                    color: var(--text-secondary);
                }
                .login-footer button {
                    background: none;
                    border: none;
                    color: var(--primary);
                    font-weight: 600;
                    cursor: pointer;
                    margin-left: 0.5rem;
                    text-decoration: underline;
                }
            `}</style>
        </div>
    );
};

export default Login;
