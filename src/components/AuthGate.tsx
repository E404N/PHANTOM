import { useState, type FormEvent } from 'react';
import { Lock, ShieldCheck } from 'lucide-react';
import { apiRequest, setAuthToken, type AuthUser } from '../lib/api';

interface AuthGateProps {
  setupRequired: boolean;
  envPasswordConfigured: boolean;
  onAuthenticated: (user: AuthUser) => void;
}

export function AuthGate({ setupRequired, envPasswordConfigured, onAuthenticated }: AuthGateProps) {
  const [email, setEmail] = useState('admin@phantom.local');
  const [displayName, setDisplayName] = useState('Security Lead');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      if (setupRequired) {
        const res = await apiRequest<{ token: string; user: AuthUser }>('/auth/setup', {
          method: 'POST',
          body: JSON.stringify({ email, displayName, password }),
        });
        setAuthToken(res.token);
        onAuthenticated(res.user);
      } else {
        const res = await apiRequest<{ token: string; user: AuthUser }>('/auth/login', {
          method: 'POST',
          body: JSON.stringify({ email, password }),
        });
        setAuthToken(res.token);
        onAuthenticated(res.user);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen bg-[#090B0E] text-[#E6EDF3] flex items-center justify-center p-6">
      <div className="w-full max-w-md bg-[#11151B] border border-[#222933] rounded-xl p-8">
        <div className="flex items-center gap-4 mb-6">
          <img
            src="/assets/logo/phantom-logo.svg"
            alt="PHANTOM Logo"
            className="w-12 h-12 shrink-0"
          />
          <div>
            <h1 className="text-xl font-bold tracking-tight text-[#E6EDF3]">PHANTOM</h1>
            <p className="text-xs text-[#8B949E]">Error404NotFound! · Security Intelligence</p>
          </div>
        </div>

        <h2 className="text-base font-semibold text-[#E6EDF3] mb-1">
          {setupRequired ? 'Claim Administrator Access' : 'Sign in to Console'}
        </h2>
        <p className="text-sm text-[#8B949E] mb-6 leading-relaxed">
          {setupRequired
            ? 'First-run setup: create your local administrator password to lock this workspace. Passwords are stored using salted scrypt hashing.'
            : envPasswordConfigured
              ? 'Authenticate using your configured server administrator password.'
              : 'Enter your administrator credentials to access threat intelligence and analysis modules.'}
        </p>

        <form onSubmit={handleSubmit} className="space-y-4">
          {setupRequired && (
            <div>
              <label className="block text-xs font-medium text-[#8B949E] mb-1.5">Display Name</label>
              <input
                type="text"
                required
                minLength={2}
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                className="w-full bg-[#090B0E] border border-[#222933] rounded-lg px-3.5 py-2.5 text-sm text-[#E6EDF3] focus:outline-none focus:border-[#22C55E]"
              />
            </div>
          )}

          <div>
            <label className="block text-xs font-medium text-[#8B949E] mb-1.5">Email Address</label>
            <input
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full bg-[#090B0E] border border-[#222933] rounded-lg px-3.5 py-2.5 text-sm font-mono text-[#E6EDF3] focus:outline-none focus:border-[#22C55E]"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-[#8B949E] mb-1.5">
              {setupRequired ? 'New Administrator Password (8+ chars)' : 'Password'}
            </label>
            <input
              type="password"
              required
              minLength={setupRequired ? 8 : 1}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder={setupRequired ? 'Choose a strong password' : 'Enter password'}
              className="w-full bg-[#090B0E] border border-[#222933] rounded-lg px-3.5 py-2.5 text-sm text-[#E6EDF3] focus:outline-none focus:border-[#22C55E]"
            />
          </div>

          {error && (
            <div className="text-xs text-[#F87171] bg-[#2D1418] border border-[#7F1D1D] rounded-lg px-3 py-2">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full flex items-center justify-center gap-2 bg-[#22C55E] hover:bg-[#16A34A] disabled:opacity-60 text-[#090B0E] font-semibold text-sm rounded-lg px-4 py-2.5 transition-colors cursor-pointer"
          >
            {setupRequired ? <ShieldCheck className="w-4 h-4" /> : <Lock className="w-4 h-4" />}
            {loading ? 'Verifying…' : setupRequired ? 'Create Admin & Enter' : 'Sign In'}
          </button>
        </form>

        <p className="mt-6 text-xs text-[#6E7681] leading-relaxed">
          Sessions use server-verified Bearer tokens held strictly in memory. Reloading clears your session token for safety.
        </p>
      </div>
    </div>
  );
}
