import React, { useEffect, useState, useCallback } from 'react';
import { AlertOctagon, ArrowLeft, RefreshCw, Shield } from 'lucide-react';
import { Header } from './components/Header';
import { Sidebar, SidebarTab } from './components/Sidebar';
import { OverviewDashboard } from './components/OverviewDashboard';
import { ProjectList } from './components/ProjectList';
import { CreateProjectModal } from './components/CreateProjectModal';
import { ScanDetailView } from './components/ScanDetailView';
import { ProjectDetailView } from './components/ProjectDetailView';
import { FindingsHubView } from './components/FindingsHubView';
import { RiskAnalyticsView } from './components/RiskAnalyticsView';
import { RepoSecurityView } from './components/RepoSecurityView';
import { ApiSecurityView } from './components/ApiSecurityView';
import { CloudSecurityView } from './components/CloudSecurityView';
import { ReportsView } from './components/ReportsView';
import { SettingsView } from './components/SettingsView';
import { IntegrationsView } from './components/IntegrationsView';
import { WorkspacesView } from './components/WorkspacesView';
import { LoginPage } from './components/LoginPage';
import { RegisterPage } from './components/RegisterPage';
import { ForgotPasswordPage } from './components/ForgotPasswordPage';
import { ResetPasswordPage } from './components/ResetPasswordPage';
import { VerifyEmailPage } from './components/VerifyEmailPage';
import { UnverifiedEmailBanner } from './components/UnverifiedEmailBanner';
import { AuthProvider, useAuth } from './context/AuthContext';
import { fetchSystemHealth, fetchProjects, isAuthStatusError } from './services/api';
import { SystemHealth } from './types/system';
import { Project } from './types/project';
import { AppRoute, parseRoute, navigate } from './utils/routing';

const AppContent: React.FC = () => {
  const { user, authStatus, isAuthenticated, isLoading } = useAuth();
  const [health, setHealth] = useState<SystemHealth | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [latencyMs, setLatencyMs] = useState<number>(0);
  const [loadingHealth, setLoadingHealth] = useState<boolean>(true);
  const [sidebarOpen, setSidebarOpen] = useState<boolean>(false);

  // Derive route state from current browser URL
  const [route, setRoute] = useState<AppRoute>(() =>
    parseRoute(window.location.hash, window.location.pathname)
  );

  // Projects State
  const [projects, setProjects] = useState<Project[]>([]);
  const [loadingProjects, setLoadingProjects] = useState<boolean>(false);
  const [projectsAuthBlocked, setProjectsAuthBlocked] = useState<boolean>(false);
  const [projectsAuthDisabled, setProjectsAuthDisabled] = useState<boolean>(false);
  const [projectsError, setProjectsError] = useState<string | null>(null);
  const [isCreateModalOpen, setIsCreateModalOpen] = useState<boolean>(false);

  // Sync route on hashchange (browser forward, back, or direct URL edits)
  useEffect(() => {
    const onHashChange = () => {
      setRoute(parseRoute(window.location.hash, window.location.pathname));
      setSidebarOpen(false);
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const loadHealth = useCallback(async () => {
    setLoadingHealth(true);
    const result = await fetchSystemHealth();
    setHealth(result.data);
    setError(result.error);
    setLatencyMs(result.latencyMs);
    setLoadingHealth(false);
  }, []);

  const loadProjects = useCallback(async () => {
    if (authStatus === 'loading') {
      return;
    }

    if (authStatus === 'unauthenticated' || authStatus === 'unavailable') {
      setProjects([]);
      setProjectsError(null);
      setProjectsAuthBlocked(true);
      setProjectsAuthDisabled(authStatus === 'unavailable');
      setLoadingProjects(false);
      return;
    }

    setLoadingProjects(true);
    setProjectsError(null);
    setProjectsAuthBlocked(false);
    setProjectsAuthDisabled(false);
    try {
      const data = await fetchProjects();
      setProjects(data);
    } catch (err: unknown) {
      const status = (err as { status?: number })?.status;
      if (isAuthStatusError(err)) {
        setProjects([]);
        setProjectsAuthBlocked(true);
        setProjectsAuthDisabled(status === 503);
      } else {
        setProjectsError(err instanceof Error ? err.message : 'Failed to load projects.');
      }
    } finally {
      setLoadingProjects(false);
    }
  }, [authStatus]);

  useEffect(() => {
    loadHealth();
  }, [loadHealth]);

  useEffect(() => {
    loadProjects();
  }, [loadProjects]);

  // Bounded loading screen while restoring initial session
  if (isLoading) {
    return (
      <div
        role="status"
        aria-live="polite"
        style={{
          display: 'flex',
          minHeight: '100vh',
          alignItems: 'center',
          justifyContent: 'center',
          backgroundColor: 'var(--bg-canvas, #080c14)',
          padding: '20px',
        }}
      >
        <div
          style={{
            display: 'flex',
            flexDirection: 'column',
            alignItems: 'center',
            gap: '14px',
            textAlign: 'center',
          }}
        >
          <div
            className="brand-logo-badge"
            style={{
              width: '48px',
              height: '48px',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              borderRadius: '12px',
            }}
          >
            <Shield size={26} />
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', color: 'var(--text-primary, #f1f5f9)', fontSize: '0.94rem', fontWeight: 600 }}>
            <RefreshCw size={15} className="spin" color="var(--accent-cyan, #06b6d4)" />
            <span>Checking session status...</span>
          </div>
          <div style={{ fontSize: '0.78rem', color: 'var(--text-muted, #64748b)' }}>
            Verifying your Sentriq workspace session
          </div>
        </div>
      </div>
    );
  }

  // Handle dedicated full-screen auth routes
  if (route.view === 'login') {
    if (isAuthenticated) {
      navigate({ view: 'overview' });
      return null;
    }
    return <LoginPage />;
  }

  if (route.view === 'register') {
    if (isAuthenticated) {
      navigate({ view: 'overview' });
      return null;
    }
    return <RegisterPage />;
  }

  if (route.view === 'forgot-password') {
    if (isAuthenticated) {
      navigate({ view: 'overview' });
      return null;
    }
    return <ForgotPasswordPage />;
  }

  if (route.view === 'reset-password') {
    return <ResetPasswordPage token={route.token} />;
  }

  if (route.view === 'verify-email') {
    return <VerifyEmailPage token={route.token} />;
  }

  // Determine active sidebar tab
  const currentTab: SidebarTab =
    route.view === 'overview'
      ? 'overview'
      : route.view === 'findings'
      ? 'findings'
      : route.view === 'analytics'
      ? 'analytics'
      : route.view === 'repositories' || route.view === 'repository'
      ? 'repositories'
      : route.view === 'api-security'
      ? 'api-security'
      : route.view === 'cloud-security'
      ? 'cloud-security'
      : route.view === 'reports'
      ? 'reports'
      : route.view === 'settings'
      ? 'settings'
      : route.view === 'integrations'
      ? 'integrations'
      : route.view === 'workspaces'
      ? 'workspaces'
      : 'projects';

  const handleSelectTab = (tab: SidebarTab) => {
    navigate({ view: tab });
  };

  const handleSelectScan = (scanId: string) => {
    navigate({ view: 'scan', scanId });
  };

  const handleSelectProject = (projectId: string) => {
    navigate({ view: 'project', projectId });
  };

  return (
    <div className="app-container">
      <Sidebar
        currentTab={currentTab}
        onSelectTab={handleSelectTab}
        isOpen={sidebarOpen}
        onClose={() => setSidebarOpen(false)}
      />
      <div className="main-content">
        <Header
          health={health}
          loading={loadingHealth}
          onRefresh={loadHealth}
          sidebarOpen={sidebarOpen}
          onToggleSidebar={() => setSidebarOpen((open) => !open)}
        />

        {isAuthenticated && user && user.is_verified === false && (
          <UnverifiedEmailBanner email={user.email} />
        )}

        <main className="page-body">
          {route.view === 'error' ? (
            <div className="surface-card" style={{ padding: '40px', textAlign: 'center' }}>
              <AlertOctagon size={36} color="var(--accent-rose)" style={{ margin: '0 auto 12px' }} />
              <p style={{ fontWeight: 600, color: 'var(--text-primary)', marginBottom: '6px' }}>
                {route.message}
              </p>
              {route.submessage && (
                <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginBottom: '20px' }}>
                  {route.submessage}
                </p>
              )}
              <button className="btn-secondary" onClick={() => navigate({ view: 'projects' })}>
                <ArrowLeft size={14} /> Back to Projects
              </button>
            </div>
          ) : route.view === 'findings' ? (
            <FindingsHubView
              initialFindingId={route.findingId}
              onNavigateScan={handleSelectScan}
              onNavigateProject={handleSelectProject}
            />
          ) : route.view === 'analytics' ? (
            <RiskAnalyticsView
              onNavigateProject={handleSelectProject}
              onNavigateFindings={() => navigate({ view: 'findings' })}
            />
          ) : route.view === 'repositories' || route.view === 'repository' ? (
            <RepoSecurityView />
          ) : route.view === 'api-security' ? (
            <ApiSecurityView />
          ) : route.view === 'cloud-security' ? (
            <CloudSecurityView />
          ) : route.view === 'reports' ? (
            <ReportsView />
          ) : route.view === 'settings' ? (
            <SettingsView />
          ) : route.view === 'integrations' ? (
            <IntegrationsView />
          ) : route.view === 'workspaces' ? (
            <WorkspacesView />
          ) : route.view === 'scan' ? (
            <ScanDetailView
              scanId={route.scanId}
              initialFindingId={route.findingId}
              onBack={() => navigate({ view: 'projects' })}
              onSelectFinding={(fId) =>
                navigate({ view: 'scan', scanId: route.scanId, findingId: fId ?? undefined })
              }
            />
          ) : route.view === 'project' ? (
            <ProjectDetailView
              projectId={route.projectId}
              onBack={() => navigate({ view: 'projects' })}
              onSelectScan={handleSelectScan}
              onProjectUpdated={loadProjects}
            />
          ) : route.view === 'overview' ? (
            <OverviewDashboard
              health={health}
              healthError={error}
              latencyMs={latencyMs}
              projects={projects}
              loadingProjects={loadingProjects}
              onRefreshProjects={loadProjects}
              onOpenCreateProject={() => setIsCreateModalOpen(true)}
              onSelectProject={handleSelectProject}
              onSelectScan={handleSelectScan}
              onNavigateProjects={() => navigate({ view: 'projects' })}
              onNavigateFindings={() => navigate({ view: 'findings' })}
              onNavigateAnalytics={() => navigate({ view: 'analytics' })}
            />
          ) : (
            <ProjectList
              projects={projects}
              loading={loadingProjects}
              authBlocked={projectsAuthBlocked}
              authDisabled={projectsAuthDisabled}
              error={projectsError}
              onRetry={loadProjects}
              onOpenCreateModal={() => setIsCreateModalOpen(true)}
              onSelectScan={handleSelectScan}
              onSelectProject={handleSelectProject}
              onProjectUpdated={loadProjects}
            />
          )}
        </main>
      </div>

      <CreateProjectModal
        isOpen={isCreateModalOpen}
        onClose={() => setIsCreateModalOpen(false)}
        onProjectCreated={(newProject) => {
          setProjects((prev) => [newProject, ...prev]);
          loadProjects();
          navigate({ view: 'projects' });
        }}
      />
    </div>
  );
};

export const App: React.FC = () => {
  return (
    <AuthProvider>
      <AppContent />
    </AuthProvider>
  );
};

export default App;
