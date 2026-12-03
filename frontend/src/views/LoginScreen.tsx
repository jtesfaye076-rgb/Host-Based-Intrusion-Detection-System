import React, { useState } from 'react';
import { Icons } from '../components/common/Icons';
import { useTheme } from '../context/ThemeContext';

interface LoginScreenProps {
  onLogin: (username: string, password: string) => Promise<string | null>;
}

export const LoginScreen: React.FC<LoginScreenProps> = ({ onLogin }) => {
  const { theme, toggleTheme } = useTheme();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [loading,  setLoading]  = useState(false);
  const [error,    setError]    = useState<string | null>(null);
  const [showPass, setShowPass] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!username.trim() || !password) return;
    setLoading(true);
    setError(null);
    const err = await onLogin(username.trim(), password);
    if (err) setError(err);
    setLoading(false);
  };

  return (
    <div className="login-screen">
      {/* Theme toggle top-right */}
      <button
        className="btn btn-ghost btn-icon"
        onClick={toggleTheme}
        title="Toggle theme"
        style={{ position: 'fixed', top: 16, right: 16 }}
      >
        {theme === 'dark' ? <Icons.Sun size={16} /> : <Icons.Moon size={16} />}
      </button>

      <div className="login-card">
        {/* Brand */}
        <div className="login-brand">
          <div className="login-brand-icon">
            <Icons.Shield size={18} color="var(--color-primary)" />
          </div>
          <div>
            <div className="login-brand-name">
              SENTINEL<span style={{ color: 'var(--color-primary)' }}>.HIDS</span>
            </div>
            <div className="login-brand-sub">Enterprise Security Platform</div>
          </div>
        </div>

        {/* Heading */}
        <div>
          <div style={{ fontSize: '1.0625rem', fontWeight: 700, color: 'var(--color-text-primary)' }}>
            Sign in to your account
          </div>
          <div style={{ fontSize: '12px', color: 'var(--color-text-muted)', marginTop: '3px' }}>
            Default credentials: <code style={{ fontFamily: 'var(--font-mono)', color: 'var(--color-primary)' }}>admin / admin123</code>
          </div>
        </div>

        {/* Form */}
        <form className="login-form" onSubmit={handleSubmit}>
          <div className="login-form-field">
            <label className="form-label" htmlFor="login-username">Username</label>
            <input
              id="login-username"
              type="text"
              className="input"
              placeholder="admin"
              value={username}
              onChange={e => setUsername(e.target.value)}
              autoComplete="username"
              autoFocus
              disabled={loading}
            />
          </div>

          <div className="login-form-field">
            <label className="form-label" htmlFor="login-password">Password</label>
            <div style={{ position: 'relative' }}>
              <input
                id="login-password"
                type={showPass ? 'text' : 'password'}
                className="input"
                placeholder="••••••••"
                value={password}
                onChange={e => setPassword(e.target.value)}
                autoComplete="current-password"
                disabled={loading}
                style={{ paddingRight: '36px' }}
              />
              <button
                type="button"
                className="btn btn-ghost btn-icon"
                onClick={() => setShowPass(!showPass)}
                style={{ position: 'absolute', right: 4, top: '50%', transform: 'translateY(-50%)', padding: '4px' }}
                tabIndex={-1}
              >
                <Icons.Eye size={14} />
              </button>
            </div>
          </div>

          {error && (
            <div className="login-error">
              {error}
            </div>
          )}

          <button
            type="submit"
            className="btn btn-primary btn-lg"
            disabled={loading || !username.trim() || !password}
            style={{ width: '100%', marginTop: '4px', justifyContent: 'center' }}
          >
            {loading ? 'Authenticating…' : 'Sign In'}
          </button>
        </form>

        <div className="login-footer">
          SENTINEL.HIDS v1.0 Production &nbsp;·&nbsp; JWT Authentication
        </div>
      </div>
    </div>
  );
};
