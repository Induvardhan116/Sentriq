import React from 'react';
import { Shield, Activity, RefreshCw, Menu, X } from 'lucide-react';
import { SystemHealth } from '../types/system';
import { UserProfileMenu } from './UserProfileMenu';

interface HeaderProps {
  health: SystemHealth | null;
  loading: boolean;
  onRefresh: () => void;
  sidebarOpen?: boolean;
  onToggleSidebar?: () => void;
}

export const Header: React.FC<HeaderProps> = ({
  health,
  loading,
  onRefresh,
  sidebarOpen = false,
  onToggleSidebar,
}) => {
  const isHealthy = health?.status === 'healthy';
  const isConnected = !!health;

  const statusBadgeClass = !isConnected
    ? loading
      ? 'badge-secondary'
      : 'badge-rose'
    : isHealthy
    ? 'badge-emerald'
    : 'badge-amber';

  const statusLabel = !isConnected
    ? loading
      ? 'Checking API...'
      : 'API Unavailable'
    : isHealthy
    ? 'API Healthy'
    : 'API Degraded';

  return (
    <header className="top-header">
      <div className="brand-section">
        {onToggleSidebar && (
          <button
            type="button"
            className="mobile-menu-btn"
            onClick={onToggleSidebar}
            aria-label={sidebarOpen ? 'Close navigation menu' : 'Open navigation menu'}
            aria-expanded={sidebarOpen}
          >
            {sidebarOpen ? <X size={18} /> : <Menu size={18} />}
          </button>
        )}
        <div className="brand-logo-badge">
          <Shield size={20} />
        </div>
        <div>
          <div className="brand-name">Sentriq</div>
          <div className="brand-tagline">Application Security Intelligence</div>
        </div>
      </div>

      <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
        <div
          className={`badge ${statusBadgeClass}`}
          title={
            health
              ? `Environment: ${health.environment} · Database: ${health.database}`
              : 'Health probe status'
          }
        >
          <Activity size={13} />
          <span>{statusLabel}</span>
        </div>

        <button
          type="button"
          className="btn-secondary"
          onClick={onRefresh}
          disabled={loading}
          title="Refresh backend health check"
          aria-label="Refresh backend health check"
          style={{ padding: '6px 10px', fontSize: '0.78rem' }}
        >
          <RefreshCw size={13} className={loading ? 'spin' : undefined} />
          <span>Refresh</span>
        </button>

        <UserProfileMenu />
      </div>
    </header>
  );
};
