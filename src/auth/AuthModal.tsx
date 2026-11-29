import React, { useState } from 'react';
import { Fingerprint, KeyRound, Shield, X } from 'lucide-react';
import { apiClient, type AuthResponse } from '../services/apiClient.ts';
import { hasLocalEnrolledPasskey, signInWithDevicePasskey } from '../services/webauthnClient.ts';

interface AuthModalProps {
  initialMode: 'login' | 'register';
  onClose: () => void;
  onAuthenticated: (auth: AuthResponse) => void;
}

export const AuthModal: React.FC<AuthModalProps> = ({
  initialMode,
  onClose,
  onAuthenticated,
}) => {
  const [tab, setTab] = useState<'login' | 'register' | 'passkey'>(initialMode);
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [password, setPassword] = useState('');
  const [deviceLabel, setDeviceLabel] = useState(() =>
    typeof navigator !== 'undefined' && /Android|iPhone|iPad/i.test(navigator.userAgent)
      ? 'Mobile Web Client'
      : 'Desktop Web Workstation'
  );
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const platform =
    typeof navigator !== 'undefined' && navigator.platform ? navigator.platform : 'Modern Browser';

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      if (tab === 'register') {
        const res = await apiClient.register({
          username,
          password,
          displayName: displayName || username,
          deviceLabel,
          platform,
        });
        onAuthenticated(res);
      } else if (tab === 'login') {
        const res = await apiClient.login({
          username,
          password,
          deviceLabel,
          platform,
        });
        onAuthenticated(res);
      } else {
        const res = await signInWithDevicePasskey(username, deviceLabel, platform);
        onAuthenticated(res);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Verification failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleGuestSignIn = async () => {
    setError(null);
    setLoading(true);
    try {
      const res = await apiClient.guestSession({ deviceLabel, platform });
      onAuthenticated(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Guest gateway unavailable.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="rooh-auth-title"
    >
      <div className="w-full max-w-md rounded-xl border border-zinc-800 bg-[#111115] p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <span className="w-8 h-8 rounded-lg bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
              <Shield className="w-4 h-4" />
            </span>
            <div>
              <h2 id="rooh-auth-title" className="font-display text-lg font-bold text-white">
                ROOH ID Verification
              </h2>
              <p className="text-xs text-zinc-400">
                Create your own ROOH ID or sign in—zero IP addresses logged.
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            aria-label="Close authentication modal"
            className="text-zinc-400 hover:text-white p-1"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Segmented Mode Control */}
        <div className="mt-5 grid grid-cols-3 gap-1 p-1 rounded-lg bg-zinc-900 border border-zinc-800 text-xs font-medium">
          <button
            type="button"
            onClick={() => {
              setTab('login');
              setError(null);
            }}
            className={`py-2 rounded-md transition-colors whitespace-nowrap ${
              tab === 'login' ? 'bg-zinc-800 text-white' : 'text-zinc-400 hover:text-zinc-200'
            }`}
          >
            Sign In
          </button>
          <button
            type="button"
            onClick={() => {
              setTab('register');
              setError(null);
            }}
            className={`py-2 rounded-md transition-colors whitespace-nowrap ${
              tab === 'register' ? 'bg-zinc-800 text-white' : 'text-zinc-400 hover:text-zinc-200'
            }`}
          >
            Create ROOH ID
          </button>
          <button
            type="button"
            onClick={() => {
              setTab('passkey');
              setError(null);
            }}
            className={`py-2 rounded-md transition-colors whitespace-nowrap ${
              tab === 'passkey' ? 'bg-zinc-800 text-white' : 'text-zinc-400 hover:text-zinc-200'
            }`}
          >
            Passkey
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          <div>
            <label htmlFor="rooh-username" className="block text-xs font-medium text-zinc-300 mb-1.5">
              ROOH ID or Username
            </label>
            <input
              id="rooh-username"
              type="text"
              required
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="Choose any username (e.g. kaptirooh)"
              className="w-full px-3.5 py-2.5 rounded-lg bg-zinc-950 border border-zinc-800 text-sm text-white focus:outline-none focus:border-emerald-500"
            />
          </div>

          {tab === 'register' && (
            <div>
              <label htmlFor="rooh-display" className="block text-xs font-medium text-zinc-300 mb-1.5">
                Display Name
              </label>
              <input
                id="rooh-display"
                type="text"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                placeholder="Your display name"
                className="w-full px-3.5 py-2.5 rounded-lg bg-zinc-950 border border-zinc-800 text-sm text-white focus:outline-none focus:border-emerald-500"
              />
            </div>
          )}

          {tab !== 'passkey' ? (
            <div>
              <label htmlFor="rooh-password" className="block text-xs font-medium text-zinc-300 mb-1.5">
                Password
              </label>
              <input
                id="rooh-password"
                type="password"
                required
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Minimum 8 characters"
                className="w-full px-3.5 py-2.5 rounded-lg bg-zinc-950 border border-zinc-800 text-sm text-white focus:outline-none focus:border-emerald-500"
              />
            </div>
          ) : (
            <div className="p-3.5 rounded-lg border border-zinc-800 bg-zinc-950 text-xs text-zinc-400">
              <div className="flex items-center gap-2 text-zinc-200 font-medium mb-1">
                <Fingerprint className="w-4 h-4 text-emerald-400" />
                <span>ECDSA P-256 Public-Key Verification</span>
              </div>
              {username && hasLocalEnrolledPasskey(username)
                ? 'Local signing key ready in this browser session.'
                : 'Enroll a passkey in ROOH GUARD after signing in to enable passwordless verification.'}
            </div>
          )}

          <div>
            <label htmlFor="rooh-device" className="block text-xs font-medium text-zinc-300 mb-1.5">
              Device Label (Bound to Session)
            </label>
            <input
              id="rooh-device"
              type="text"
              required
              value={deviceLabel}
              onChange={(e) => setDeviceLabel(e.target.value)}
              className="w-full px-3.5 py-2.5 rounded-lg bg-zinc-950 border border-zinc-800 text-sm text-white focus:outline-none focus:border-emerald-500"
            />
          </div>

          {error && (
            <div className="p-3 rounded-lg border border-red-500/40 bg-red-500/10 text-xs text-red-300">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full py-2.5 px-4 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-sm transition-colors disabled:opacity-60"
          >
            {loading
              ? 'Verifying...'
              : tab === 'register'
                ? 'Create ROOH ID & Approve Device'
                : tab === 'passkey'
                  ? 'Verify with Passkey'
                  : 'Sign In & Approve Device'}
          </button>
        </form>

        <div className="mt-4 pt-4 border-t border-zinc-800/80 flex items-center justify-between gap-2">
          <span className="text-xs text-zinc-500">Instant Ephemeral Sandbox</span>
          <button
            type="button"
            onClick={handleGuestSignIn}
            disabled={loading}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 hover:text-emerald-300 whitespace-nowrap"
          >
            <KeyRound className="w-3.5 h-3.5" />
            <span>Continue as Guest</span>
          </button>
        </div>
      </div>
    </div>
  );
};
