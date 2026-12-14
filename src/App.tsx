import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  BookOpen,
  Brain,
  Database,
  FileBarChart,
  FileText,
  Fingerprint,
  GitBranch,
  History,
  Info,
  LayoutDashboard,
  LogOut,
  Menu,
  Settings,
  Shield,
  X,
} from 'lucide-react';
import { apiRequest, setAuthToken, type AuthUser } from './lib/api';
import { AuthGate } from './components/AuthGate';
import { OverviewPage, type OverviewData } from './components/OverviewPage';
import { SentinelPage } from './components/SentinelPage';
import { NeuralCorePage } from './components/NeuralCorePage';
import { LogHunterPage } from './components/LogHunterPage';
import { GraphXPage } from './components/GraphXPage';
import { IntelPage } from './components/IntelPage';
import { ForensicPage } from './components/ForensicPage';
import { MonitorPage } from './components/MonitorPage';
import { ReportsPage } from './components/ReportsPage';
import { AboutPage, ApiDocsPage, SettingsPage, TasksPage } from './components/SecondaryPages';

const NAV_ITEMS = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard, group: 'Workspace' },
  { id: 'sentinel', label: 'Sentinel', icon: Shield, group: 'Modules' },
  { id: 'neuralcore', label: 'NeuralCore', icon: Brain, group: 'Modules' },
  { id: 'loghunter', label: 'LogHunter', icon: FileText, group: 'Modules' },
  { id: 'graphx', label: 'GraphX Explorer', icon: GitBranch, group: 'Modules' },
  { id: 'intel', label: 'Threat Intel', icon: Database, group: 'Modules' },
  { id: 'forensic', label: 'Forensic', icon: Fingerprint, group: 'Modules' },
  { id: 'monitor', label: 'Monitoring', icon: Activity, group: 'Operations' },
  { id: 'reports', label: 'Reports', icon: FileBarChart, group: 'Operations' },
  { id: 'tasks', label: 'Task History', icon: History, group: 'Operations' },
  { id: 'settings', label: 'Settings', icon: Settings, group: 'System' },
  { id: 'api', label: 'API Docs', icon: BookOpen, group: 'System' },
  { id: 'about', label: 'About PHANTOM', icon: Info, group: 'System' },
] as const;

export default function App() {
  const [authStatus, setAuthStatus] = useState<{ setupRequired: boolean; envPasswordConfigured: boolean } | null>(null);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [activePage, setActivePage] = useState<string>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [loadingOverview, setLoadingOverview] = useState(false);
  const [sampleBusy, setSampleBusy] = useState(false);

  useEffect(() => {
    void fetch('/api/v1/auth/status')
      .then((r) => r.json())
      .then((d) => setAuthStatus({ setupRequired: Boolean(d.setupRequired), envPasswordConfigured: Boolean(d.envPasswordConfigured) }))
      .catch(() => setAuthStatus({ setupRequired: false, envPasswordConfigured: false }));
  }, []);

  const refreshOverview = useCallback(async () => {
    if (!user) return;
    setLoadingOverview(true);
    try {
      const data = await apiRequest<OverviewData>('/dashboard/overview');
      setOverview(data);
    } catch {
      // If session expired, clear user to show sign-in gate
      setUser(null);
      setAuthToken(null);
    } finally {
      setLoadingOverview(false);
    }
  }, [user]);

  useEffect(() => {
    if (user) {
      void refreshOverview();
    }
  }, [user, refreshOverview]);

  async function handleLoadSample() {
    setSampleBusy(true);
    try {
      await apiRequest('/sample-data/load', { method: 'POST' });
      await refreshOverview();
    } finally {
      setSampleBusy(false);
    }
  }

  function handleSignOut() {
    setAuthToken(null);
    setUser(null);
    setOverview(null);
    void fetch('/api/v1/auth/status')
      .then((r) => r.json())
      .then((d) => setAuthStatus({ setupRequired: Boolean(d.setupRequired), envPasswordConfigured: Boolean(d.envPasswordConfigured) }));
  }

  if (!authStatus) {
    return (
      <div className="min-h-screen bg-[#090B0E] flex items-center justify-center text-sm text-[#8B949E]">
        Initializing PHANTOM…
      </div>
    );
  }

  if (!user) {
    return (
      <AuthGate
        setupRequired={authStatus.setupRequired}
        envPasswordConfigured={authStatus.envPasswordConfigured}
        onAuthenticated={(u) => setUser(u)}
      />
    );
  }

  const currentNav = NAV_ITEMS.find((n) => n.id === activePage) ?? NAV_ITEMS[0];
  const groups = ['Workspace', 'Modules', 'Operations', 'System'] as const;

  const sidebarContent = (
    <div className="flex flex-col h-full">
      <div className="px-5 py-4 border-b border-[#1B212A] flex items-center gap-3">
        <img src="/assets/logo/phantom-logo.svg" alt="PHANTOM" className="w-8 h-8 shrink-0" />
        <div className="min-w-0">
          <div className="text-sm font-bold tracking-tight text-[#E6EDF3] font-display whitespace-nowrap">PHANTOM</div>
          <div className="text-[11px] text-[#6E7681] truncate">Error404NotFound!</div>
        </div>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
        {groups.map((group) => (
          <div key={group}>
            <div className="px-2.5 mb-1.5 text-[11px] font-medium text-[#6E7681]">{group}</div>
            <div className="space-y-0.5">
              {NAV_ITEMS.filter((i) => i.group === group).map((item) => {
                const Icon = item.icon;
                const active = activePage === item.id;
                return (
                  <button
                    key={item.id}
                    onClick={() => {
                      setActivePage(item.id);
                      setMobileMenuOpen(false);
                    }}
                    className={`w-full flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      active
                        ? 'bg-[#14231A] text-[#22C55E]'
                        : 'text-[#8B949E] hover:text-[#E6EDF3] hover:bg-[#161B23]'
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" />
                    <span className="truncate">{item.label}</span>
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="p-3 border-t border-[#1B212A]">
        <div className="px-2 py-2 flex items-center justify-between gap-2">
          <div className="min-w-0">
            <div className="text-xs font-medium text-[#E6EDF3] truncate">{user.displayName}</div>
            <div className="text-[11px] text-[#6E7681] truncate">{user.email}</div>
          </div>
          <button
            onClick={handleSignOut}
            title="Sign out"
            className="p-1.5 rounded-lg text-[#8B949E] hover:text-[#F87171] hover:bg-[#161B23] cursor-pointer shrink-0"
          >
            <LogOut className="w-4 h-4" />
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#090B0E] text-[#E6EDF3] flex">
      {/* Desktop sidebar */}
      <aside className="hidden lg:block w-60 shrink-0 bg-[#11151B] border-r border-[#1B212A] sticky top-0 h-screen">
        {sidebarContent}
      </aside>

      {/* Mobile drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-black/60" onClick={() => setMobileMenuOpen(false)} />
          <aside className="relative w-64 max-w-[80vw] bg-[#11151B] border-r border-[#222933] h-full z-10">
            <button
              onClick={() => setMobileMenuOpen(false)}
              className="absolute right-3 top-4 p-1.5 text-[#8B949E] hover:text-[#E6EDF3] cursor-pointer"
              aria-label="Close navigation"
            >
              <X className="w-4 h-4" />
            </button>
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main viewport */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-14 shrink-0 border-b border-[#1B212A] bg-[#0D1015]/95 backdrop-blur px-4 lg:px-8 flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <button
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-1.5 rounded-lg text-[#8B949E] hover:text-[#E6EDF3] hover:bg-[#161B23] cursor-pointer"
              aria-label="Open navigation"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-[#6E7681] hidden sm:inline whitespace-nowrap">PHANTOM</span>
              <span className="text-[#303946] hidden sm:inline">/</span>
              <h1 className="font-semibold text-[#E6EDF3] truncate whitespace-nowrap">{currentNav.label}</h1>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <button
              onClick={() => setActivePage('sentinel')}
              className="px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-[#22C55E] hover:bg-[#16A34A] text-[#090B0E] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              New Analysis
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-8 max-w-[1440px] w-full mx-auto">
          {activePage === 'overview' && (
            <OverviewPage
              data={overview}
              loading={loadingOverview}
              onNavigate={setActivePage}
              onLoadSample={handleLoadSample}
              sampleBusy={sampleBusy}
            />
          )}
          {activePage === 'sentinel' && <SentinelPage onMutated={() => void refreshOverview()} />}
          {activePage === 'neuralcore' && <NeuralCorePage onMutated={() => void refreshOverview()} />}
          {activePage === 'loghunter' && <LogHunterPage onMutated={() => void refreshOverview()} />}
          {activePage === 'graphx' && <GraphXPage onMutated={() => void refreshOverview()} />}
          {activePage === 'intel' && <IntelPage onMutated={() => void refreshOverview()} />}
          {activePage === 'forensic' && <ForensicPage onMutated={() => void refreshOverview()} />}
          {activePage === 'monitor' && <MonitorPage />}
          {activePage === 'reports' && <ReportsPage onMutated={() => void refreshOverview()} />}
          {activePage === 'tasks' && <TasksPage />}
          {activePage === 'settings' && <SettingsPage onMutated={() => void refreshOverview()} />}
          {activePage === 'api' && <ApiDocsPage />}
          {activePage === 'about' && <AboutPage />}
        </main>
      </div>
    </div>
  );
}
