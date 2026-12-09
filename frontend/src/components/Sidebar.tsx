import React, { useEffect } from 'react';
import {
  LayoutDashboard,
  FolderLock,
  GitBranch,
  AlertOctagon,
  Gauge,
  FileText,
  SlidersHorizontal,
  Code2,
  Cloud,
  Webhook,
  Users,
  Shield,
  X,
} from 'lucide-react';

export type SidebarTab =
  | 'overview'
  | 'projects'
  | 'findings'
  | 'analytics'
  | 'repositories'
  | 'api-security'
  | 'cloud-security'
  | 'reports'
  | 'settings'
  | 'integrations'
  | 'workspaces';

interface SidebarProps {
  currentTab: SidebarTab;
  onSelectTab: (tab: SidebarTab) => void;
  isOpen?: boolean;
  onClose?: () => void;
}

interface NavItem {
  id: SidebarTab;
  label: string;
  icon: React.ReactNode;
}

const PLATFORM_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Overview', icon: <LayoutDashboard size={16} /> },
  { id: 'projects', label: 'Projects & Scans', icon: <FolderLock size={16} /> },
];

const SECURITY_ITEMS: NavItem[] = [
  { id: 'findings', label: 'Findings', icon: <AlertOctagon size={16} /> },
  { id: 'analytics', label: 'Risk Analytics', icon: <Gauge size={16} /> },
  { id: 'repositories', label: 'Repository Security', icon: <GitBranch size={16} /> },
  { id: 'api-security', label: 'API Security', icon: <Code2 size={16} /> },
  { id: 'cloud-security', label: 'Cloud Security', icon: <Cloud size={16} /> },
];

const MANAGEMENT_ITEMS: NavItem[] = [
  { id: 'reports', label: 'Reports', icon: <FileText size={16} /> },
  { id: 'integrations', label: 'Integrations', icon: <Webhook size={16} /> },
  { id: 'workspaces', label: 'Workspaces', icon: <Users size={16} /> },
  { id: 'settings', label: 'Settings', icon: <SlidersHorizontal size={16} /> },
];

export const Sidebar: React.FC<SidebarProps> = ({
  currentTab,
  onSelectTab,
  isOpen = false,
  onClose,
}) => {
  useEffect(() => {
    if (!isOpen || !onClose) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        onClose();
      }
    };
    document.addEventListener('keydown', handleKeyDown);
    return () => document.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  const handleSelect = (tab: SidebarTab) => {
    onSelectTab(tab);
    onClose?.();
  };

  const renderGroup = (heading: string, items: NavItem[], marginTop = 0) => (
    <>
      <div className="nav-heading" style={marginTop ? { marginTop: `${marginTop}px` } : undefined}>
        {heading}
      </div>
      {items.map((item) => {
        const isActive = currentTab === item.id;
        return (
          <button
            key={item.id}
            type="button"
            className={`nav-link ${isActive ? 'active' : ''}`}
            aria-current={isActive ? 'page' : undefined}
            onClick={() => handleSelect(item.id)}
          >
            {item.icon}
            <span>{item.label}</span>
          </button>
        );
      })}
    </>
  );

  return (
    <>
      <div
        className={`sidebar-backdrop ${isOpen ? 'open' : ''}`}
        onClick={onClose}
        aria-hidden="true"
      />
      <aside
        className={`sidebar ${isOpen ? 'open' : ''}`}
        aria-label="Primary navigation"
      >
        <div className="sidebar-mobile-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <div className="brand-logo-badge" style={{ width: '30px', height: '30px' }}>
              <Shield size={16} />
            </div>
            <span style={{ fontWeight: 700, fontSize: '0.95rem', color: 'var(--text-primary)' }}>
              Sentriq
            </span>
          </div>
          {onClose && (
            <button
              type="button"
              className="btn-icon"
              onClick={onClose}
              aria-label="Close navigation menu"
            >
              <X size={16} />
            </button>
          )}
        </div>

        <nav className="nav-group">
          {renderGroup('Platform', PLATFORM_ITEMS)}
          {renderGroup('Security', SECURITY_ITEMS, 14)}
          {renderGroup('Management', MANAGEMENT_ITEMS, 14)}
        </nav>

        <div
          style={{
            padding: '16px 20px',
            borderTop: '1px solid var(--border-subtle)',
            fontSize: '0.72rem',
            color: 'var(--text-muted)',
            display: 'flex',
            flexDirection: 'column',
            gap: '3px',
          }}
        >
          <span style={{ fontWeight: 600, color: 'var(--text-secondary)' }}>Sentriq</span>
          <span>Application Security Posture</span>
        </div>
      </aside>
    </>
  );
};
