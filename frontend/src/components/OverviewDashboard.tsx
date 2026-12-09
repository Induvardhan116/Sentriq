import React, { useCallback, useEffect, useState } from 'react';
import {
  ShieldCheck,
  FolderLock,
  ScanSearch,
  AlertOctagon,
  Flame,
  TrendingUp,
  Plus,
  ArrowRight,
  Clock,
  Activity,
  ExternalLink,
} from 'lucide-react';
import {
  fetchFindings,
  fetchPostureTrends,
  fetchProjects,
  fetchRiskSummary,
  fetchWorkspaces,
  fetchWorkspaceAuditLogs,
  isAuthStatusError,
} from '../services/api';
import { Project } from '../types/project';
import { Finding } from '../types/finding';
import { PostureTrendsResponse, RiskSummaryResponse } from '../types/analytics';
import { SystemHealth } from '../types/system';
import { useAuth } from '../context/AuthContext';
import { SystemStatusCard } from './SystemStatusCard';
import { AuthRequiredState } from './AuthRequiredState';
import { FindingDetailModal } from './FindingDetailModal';

interface OverviewDashboardProps {
  health: SystemHealth | null;
  healthError: string | null;
  latencyMs: number;
  projects: Project[];
  loadingProjects: boolean;
  onRefreshProjects: () => Promise<void>;
  onOpenCreateProject: () => void;
  onSelectProject: (projectId: string) => void;
  onSelectScan: (scanId: string) => void;
  onNavigateProjects: () => void;
  onNavigateFindings: () => void;
  onNavigateAnalytics: () => void;
}

interface ActivityItem {
  id: string;
  label: string;
  detail: string;
  timestamp: string;
  kind: 'scan' | 'audit';
  scanId?: string;
}

const SEVERITY_BADGE: Record<string, string> = {
  critical: 'badge-critical',
  high: 'badge-high',
  medium: 'badge-medium',
  low: 'badge-low',
  informational: 'badge-info',
};

const SCAN_STATUS_MAP: Record<string, { label: string; cls: string }> = {
  queued: { label: 'Scan queued', cls: 'badge-amber' },
  pending: { label: 'Scan pending', cls: 'badge-amber' },
  running: { label: 'Scan running', cls: 'badge-cyan' },
  completed: { label: 'Scan completed', cls: 'badge-emerald' },
  failed: { label: 'Scan failed', cls: 'badge-rose' },
};

const PostureTrendChart: React.FC<{ data: PostureTrendsResponse }> = ({ data }) => {
  const points = data.data_points;
  const width = 560;
  const height = 190;
  const padLeft = 34;
  const padRight = 16;
  const padTop = 16;
  const padBottom = 28;
  const chartW = width - padLeft - padRight;
  const chartH = height - padTop - padBottom;

  const coords = points.map((pt, idx) => {
    const x =
      points.length === 1
        ? padLeft + chartW / 2
        : padLeft + (idx / (points.length - 1)) * chartW;
    const clampedScore = Math.max(0, Math.min(100, pt.posture_score));
    const y = padTop + chartH - (clampedScore / 100) * chartH;
    return { x, y, pt };
  });

  const linePath = coords
    .map((c, idx) => `${idx === 0 ? 'M' : 'L'} ${c.x.toFixed(1)} ${c.y.toFixed(1)}`)
    .join(' ');
  const areaPath = `${linePath} L ${coords[coords.length - 1].x.toFixed(1)} ${(
    padTop + chartH
  ).toFixed(1)} L ${coords[0].x.toFixed(1)} ${(padTop + chartH).toFixed(1)} Z`;

  return (
    <div style={{ width: '100%', overflowX: 'auto' }}>
      <svg
        viewBox={`0 0 ${width} ${height}`}
        style={{ width: '100%', height: 'auto', minWidth: '340px', display: 'block' }}
        role="img"
        aria-label="Security posture score trend over time"
      >
        <defs>
          <linearGradient id="overviewTrendFill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="rgba(6, 182, 212, 0.28)" />
            <stop offset="100%" stopColor="rgba(6, 182, 212, 0.0)" />
          </linearGradient>
        </defs>

        {[0, 25, 50, 75, 100].map((tick) => {
          const y = padTop + chartH - (tick / 100) * chartH;
          return (
            <g key={tick}>
              <line
                x1={padLeft}
                y1={y}
                x2={width - padRight}
                y2={y}
                stroke="rgba(148, 163, 184, 0.14)"
                strokeDasharray="3 3"
              />
              <text
                x={padLeft - 6}
                y={y + 3}
                textAnchor="end"
                fontSize="10"
                fill="#64748b"
                fontFamily="JetBrains Mono, monospace"
              >
                {tick}
              </text>
            </g>
          );
        })}

        <path d={areaPath} fill="url(#overviewTrendFill)" />
        <path
          d={linePath}
          fill="none"
          stroke="#06b6d4"
          strokeWidth="2.2"
          strokeLinejoin="round"
          strokeLinecap="round"
        />

        {coords.map((c, idx) => (
          <g key={`${c.pt.scan_id}-${idx}`}>
            <circle cx={c.x} cy={c.y} r="4" fill="#0d1322" stroke="#06b6d4" strokeWidth="2">
              <title>{`${c.pt.project_name} (${c.pt.date_label}): ${c.pt.posture_score.toFixed(0)}/100`}</title>
            </circle>
            {(idx === 0 || idx === coords.length - 1 || coords.length <= 6 || idx % 2 === 0) && (
              <text
                x={c.x}
                y={height - 6}
                textAnchor="middle"
                fontSize="9.5"
                fill="#64748b"
                fontFamily="JetBrains Mono, monospace"
              >
                {c.pt.date_label}
              </text>
            )}
          </g>
        ))}
      </svg>
    </div>
  );
};

export const OverviewDashboard: React.FC<OverviewDashboardProps> = ({
  health,
  healthError,
  latencyMs,
  projects,
  onRefreshProjects,
  onOpenCreateProject,
  onSelectProject,
  onSelectScan,
  onNavigateProjects,
  onNavigateFindings,
  onNavigateAnalytics,
}) => {
  const { authStatus } = useAuth();
  const [summary, setSummary] = useState<RiskSummaryResponse | null>(null);
  const [trends, setTrends] = useState<PostureTrendsResponse | null>(null);
  const [recentFindings, setRecentFindings] = useState<Finding[]>([]);
  const [activity, setActivity] = useState<ActivityItem[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [authBlocked, setAuthBlocked] = useState<boolean>(false);
  const [authDisabledError, setAuthDisabledError] = useState<boolean>(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [activeFinding, setActiveFinding] = useState<Finding | null>(null);

  const loadOverviewData = useCallback(async () => {
    if (authStatus === 'loading') return;
    if (authStatus === 'unauthenticated' || authStatus === 'unavailable') {
      setSummary(null);
      setTrends(null);
      setRecentFindings([]);
      setActivity([]);
      setAuthBlocked(true);
      setAuthDisabledError(authStatus === 'unavailable');
      setLoading(false);
      return;
    }

    setLoading(true);
    setLoadError(null);
    setAuthBlocked(false);
    setAuthDisabledError(false);

    try {
      const [summaryRes, trendsRes, findingsRes, projectsRes] = await Promise.all([
        fetchRiskSummary(),
        fetchPostureTrends({ days: 30 }),
        fetchFindings({ sort_by: 'created_at', sort_order: 'desc', limit: 6 }),
        fetchProjects(),
      ]);

      setSummary(summaryRes);
      setTrends(trendsRes);
      setRecentFindings(findingsRes.items);

      // Build activity stream from real backend scans + workspace audit logs
      const items: ActivityItem[] = [];
      for (const proj of projectsRes) {
        if (proj.latest_scan) {
          const s = proj.latest_scan;
          items.push({
            id: `scan-${s.id}`,
            label: `Scan ${s.status}: ${proj.name}`,
            detail:
              s.findings_count !== undefined
                ? `${s.findings_count} findings recorded`
                : proj.target_url,
            timestamp: s.completed_at || s.started_at || s.created_at,
            kind: 'scan',
            scanId: s.id,
          });
        }
      }

      try {
        const workspaces = await fetchWorkspaces();
        if (workspaces.length > 0) {
          const logs = await fetchWorkspaceAuditLogs(workspaces[0].id);
          for (const log of logs.slice(0, 6)) {
            items.push({
              id: `audit-${log.id}`,
              label: `${log.action.replace(/_/g, ' ')} (${log.resource_type})`,
              detail: log.details || log.actor_email,
              timestamp: log.created_at,
              kind: 'audit',
            });
          }
        }
      } catch {
        // Workspace audit logs are optional on personal views; ignore if unavailable
      }

      items.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
      setActivity(items.slice(0, 6));
    } catch (err: unknown) {
      const status = (err as { status?: number })?.status;
      if (isAuthStatusError(err)) {
        setAuthBlocked(true);
        setAuthDisabledError(status === 503);
      } else {
        setLoadError(err instanceof Error ? err.message : 'Unable to load security overview data.');
      }
    } finally {
      setLoading(false);
    }
  }, [authStatus]);

  useEffect(() => {
    loadOverviewData();
  }, [loadOverviewData]);

  const handleRetry = async () => {
    await Promise.all([loadOverviewData(), onRefreshProjects()]);
  };

  const hasCalculatedScore = Boolean(summary && summary.total_scans > 0);
  const totalProjects = summary ? summary.total_projects : projects.length;
  const totalScans = summary ? summary.total_scans : 0;
  const openFindings = summary ? summary.active_findings : 0;
  const criticalCount = summary ? summary.severity_distribution.critical : 0;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      {/* Welcome / Security Overview Header */}
      <section className="hero-card">
        <div style={{ maxWidth: '640px' }}>
          <h1 className="hero-title">Security Overview</h1>
          <p className="hero-subtitle">
            Monitor your application security posture, identify vulnerabilities, and manage remediation from one central workspace.
          </p>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
          <button type="button" className="btn-secondary" onClick={onNavigateFindings}>
            <AlertOctagon size={15} />
            <span>View Findings</span>
          </button>
          <button
            type="button"
            className="btn-primary"
            onClick={() => {
              onNavigateProjects();
              onOpenCreateProject();
            }}
          >
            <Plus size={15} />
            <span>Add Project</span>
          </button>
        </div>
      </section>

      {loadError && (
        <div className="alert-banner alert-danger">
          <AlertOctagon size={16} />
          <span>{loadError}</span>
        </div>
      )}

      {authBlocked ? (
        <div className="grid-two-column">
          <AuthRequiredState
            authDisabled={authDisabledError}
            hideOverviewButton
            onRetry={handleRetry}
            description={
              authDisabledError
                ? 'Authentication is temporarily unavailable. Protected workspace metrics, projects, and findings cannot be displayed.'
                : 'Sign in to view your workspace security posture, recent scans, active vulnerabilities, and trend analytics.'
            }
          />
          <SystemStatusCard health={health} error={healthError} latencyMs={latencyMs} />
        </div>
      ) : loading ? (
        <div className="surface-card" style={{ padding: '44px', textAlign: 'center', color: 'var(--text-secondary)' }}>
          Loading security overview metrics...
        </div>
      ) : (
        <>
          {/* Summary KPI Cards */}
          <div className="kpi-grid">
            <div className="kpi-card">
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span className="kpi-label">Total Projects</span>
                <FolderLock size={15} color="var(--accent-cyan)" />
              </div>
              <div className="kpi-value">{totalProjects}</div>
              <div className="kpi-subtext">
                {totalProjects === 0 ? 'No projects configured' : 'Monitored target assets'}
              </div>
            </div>

            <div className="kpi-card">
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span className="kpi-label">Total Scans</span>
                <ScanSearch size={15} color="var(--accent-blue)" />
              </div>
              <div className="kpi-value">{totalScans}</div>
              <div className="kpi-subtext">
                {totalScans === 0 ? 'No scans completed yet' : 'Completed & recorded runs'}
              </div>
            </div>

            <div className="kpi-card">
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span className="kpi-label">Open Findings</span>
                <AlertOctagon size={15} color="#fbbf24" />
              </div>
              <div className="kpi-value">{openFindings}</div>
              <div className="kpi-subtext">
                {openFindings === 0 ? 'No open findings' : 'Active issues awaiting triage'}
              </div>
            </div>

            <div className="kpi-card">
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span className="kpi-label">Critical Vulnerabilities</span>
                <Flame size={15} color="var(--accent-rose)" />
              </div>
              <div
                className="kpi-value"
                style={{ color: criticalCount > 0 ? '#fca5a5' : 'var(--text-primary)' }}
              >
                {criticalCount}
              </div>
              <div className="kpi-subtext">
                {criticalCount === 0 ? 'No critical findings' : 'Immediate attention required'}
              </div>
            </div>

            <div className="kpi-card">
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span className="kpi-label">Security Posture Score</span>
                <ShieldCheck size={15} color="var(--accent-emerald)" />
              </div>
              {hasCalculatedScore && summary ? (
                <>
                  <div style={{ display: 'flex', alignItems: 'baseline', gap: '8px' }}>
                    <span className="kpi-value">{summary.overall_posture_score.toFixed(0)}</span>
                    <span className="badge badge-cyan">Grade {summary.grade}</span>
                  </div>
                  <div className="kpi-subtext">Out of 100 across scanned assets</div>
                </>
              ) : (
                <>
                  <div className="kpi-value" style={{ fontSize: '1.15rem', color: 'var(--text-secondary)', marginTop: '4px' }}>
                    Not Calculated
                  </div>
                  <div className="kpi-subtext">Run a security scan to calculate</div>
                </>
              )}
            </div>
          </div>

          {/* Security Trends & Platform Health */}
          <div className="grid-two-column">
            <div className="surface-card">
              <div className="card-header">
                <div className="card-title-group">
                  <TrendingUp size={18} color="var(--accent-cyan)" />
                  <h2 className="card-title">Security Posture Trends</h2>
                </div>
                <button
                  type="button"
                  className="btn-secondary"
                  style={{ padding: '4px 10px', fontSize: '0.76rem' }}
                  onClick={onNavigateAnalytics}
                >
                  <span>Analytics</span>
                  <ArrowRight size={13} />
                </button>
              </div>

              {trends && trends.data_points.length >= 2 ? (
                <>
                  <PostureTrendChart data={trends} />
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      fontSize: '0.78rem',
                      color: 'var(--text-muted)',
                      borderTop: '1px solid var(--border-subtle)',
                      paddingTop: '10px',
                    }}
                  >
                    <span>{trends.data_points.length} historical data points (30 days)</span>
                    <span style={{ color: 'var(--text-secondary)', fontWeight: 500 }}>
                      Direction: {trends.trend_direction.replace(/_/g, ' ')}
                    </span>
                  </div>
                </>
              ) : (
                <div className="empty-state" style={{ padding: '28px 20px' }}>
                  <p style={{ fontWeight: 600, color: 'var(--text-primary)', margin: '0 0 6px 0' }}>
                    No Historical Trend Data Yet
                  </p>
                  <p style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', margin: 0 }}>
                    Complete at least two scans across your projects to chart posture score history over time.
                  </p>
                </div>
              )}
            </div>

            <SystemStatusCard health={health} error={healthError} latencyMs={latencyMs} />
          </div>

          {/* Recent Findings Table */}
          <div className="surface-card">
            <div className="card-header">
              <div className="card-title-group">
                <AlertOctagon size={18} color="var(--accent-rose)" />
                <h2 className="card-title">Recent Findings</h2>
              </div>
              <button
                type="button"
                className="btn-secondary"
                style={{ padding: '4px 10px', fontSize: '0.76rem' }}
                onClick={onNavigateFindings}
              >
                <span>All Findings</span>
                <ArrowRight size={13} />
              </button>
            </div>

            {recentFindings.length === 0 ? (
              <div className="empty-state" style={{ padding: '28px 20px' }}>
                <p style={{ fontWeight: 600, color: 'var(--text-primary)', margin: '0 0 6px 0' }}>
                  No Findings Recorded
                </p>
                <p style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', margin: 0 }}>
                  Detected vulnerabilities from web, repository, API, and cloud scans will appear here.
                </p>
              </div>
            ) : (
              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Vulnerability</th>
                      <th>Severity</th>
                      <th>Affected Project</th>
                      <th>Status</th>
                      <th>Detected</th>
                      <th style={{ textAlign: 'right' }}>Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {recentFindings.map((finding) => (
                      <tr key={finding.id}>
                        <td style={{ fontWeight: 600, color: 'var(--text-primary)' }}>
                          {finding.title}
                        </td>
                        <td>
                          <span className={`badge ${SEVERITY_BADGE[finding.severity] || 'badge-secondary'}`}>
                            {finding.severity}
                          </span>
                        </td>
                        <td style={{ color: 'var(--text-secondary)' }}>
                          {finding.project_name || finding.target_url || '—'}
                        </td>
                        <td>
                          <span className="badge badge-secondary">
                            {finding.status.replace(/_/g, ' ')}
                          </span>
                        </td>
                        <td style={{ color: 'var(--text-muted)', fontSize: '0.8rem' }}>
                          {new Date(finding.created_at).toLocaleDateString()}
                        </td>
                        <td style={{ textAlign: 'right' }}>
                          <button
                            type="button"
                            className="btn-secondary"
                            style={{ padding: '4px 10px', fontSize: '0.76rem' }}
                            onClick={() => setActiveFinding(finding)}
                          >
                            <span>Inspect</span>
                            <ExternalLink size={12} />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Projects Overview & Recent Activity */}
          <div className="grid-two-column">
            <div className="surface-card">
              <div className="card-header">
                <div className="card-title-group">
                  <FolderLock size={18} color="var(--accent-cyan)" />
                  <h2 className="card-title">Projects Overview</h2>
                </div>
                <button
                  type="button"
                  className="btn-secondary"
                  style={{ padding: '4px 10px', fontSize: '0.76rem' }}
                  onClick={onNavigateProjects}
                >
                  <span>All Projects</span>
                  <ArrowRight size={13} />
                </button>
              </div>

              {projects.length === 0 ? (
                <div className="empty-state" style={{ padding: '28px 20px' }}>
                  <p style={{ fontWeight: 600, color: 'var(--text-primary)', margin: '0 0 6px 0' }}>
                    No Projects Configured
                  </p>
                  <p style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', margin: '0 0 14px 0' }}>
                    Add a verified web application target to launch automated security scans.
                  </p>
                  <button type="button" className="btn-primary" onClick={onOpenCreateProject}>
                    <Plus size={14} /> Add Project
                  </button>
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                  {projects.slice(0, 6).map((proj) => {
                    const latest = proj.latest_scan;
                    const scanMeta = latest ? SCAN_STATUS_MAP[latest.status] : null;
                    return (
                      <div
                        key={proj.id}
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: '12px',
                          padding: '12px 14px',
                          borderRadius: '8px',
                          backgroundColor: 'rgba(15, 23, 42, 0.45)',
                          border: '1px solid var(--border-subtle)',
                        }}
                      >
                        <div style={{ minWidth: 0, flex: 1 }}>
                          <div
                            style={{
                              fontWeight: 600,
                              color: 'var(--text-primary)',
                              fontSize: '0.88rem',
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                            }}
                          >
                            {proj.name}
                          </div>
                          <div
                            style={{
                              fontSize: '0.76rem',
                              color: 'var(--text-muted)',
                              fontFamily: 'var(--font-mono)',
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                            }}
                          >
                            {proj.target_url}
                          </div>
                        </div>

                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexShrink: 0 }}>
                          {scanMeta ? (
                            <span className={`badge ${scanMeta.cls}`}>{scanMeta.label}</span>
                          ) : (
                            <span className="badge badge-secondary">Not scanned</span>
                          )}
                          <button
                            type="button"
                            className="btn-secondary"
                            style={{ padding: '4px 10px', fontSize: '0.76rem' }}
                            onClick={() => onSelectProject(proj.id)}
                          >
                            Open
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            <div className="surface-card">
              <div className="card-header">
                <div className="card-title-group">
                  <Activity size={18} color="var(--accent-blue)" />
                  <h2 className="card-title">Recent Activity</h2>
                </div>
              </div>

              {activity.length === 0 ? (
                <div className="empty-state" style={{ padding: '28px 20px' }}>
                  <p style={{ fontWeight: 600, color: 'var(--text-primary)', margin: '0 0 6px 0' }}>
                    No Recent Activity
                  </p>
                  <p style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', margin: 0 }}>
                    Scan executions and workspace audit events will appear here automatically.
                  </p>
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                  {activity.map((item) => (
                    <div
                      key={item.id}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: '12px',
                        padding: '10px 12px',
                        borderRadius: '8px',
                        backgroundColor: 'rgba(15, 23, 42, 0.45)',
                        border: '1px solid var(--border-subtle)',
                      }}
                    >
                      <div style={{ minWidth: 0, flex: 1 }}>
                        <div style={{ fontSize: '0.84rem', fontWeight: 600, color: 'var(--text-primary)', textTransform: 'capitalize' }}>
                          {item.label}
                        </div>
                        <div style={{ fontSize: '0.76rem', color: 'var(--text-muted)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          {item.detail}
                        </div>
                      </div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexShrink: 0 }}>
                        <span style={{ fontSize: '0.74rem', color: 'var(--text-muted)', display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                          <Clock size={12} />
                          {new Date(item.timestamp).toLocaleDateString()}
                        </span>
                        {item.scanId && (
                          <button
                            type="button"
                            className="btn-secondary"
                            style={{ padding: '3px 8px', fontSize: '0.74rem' }}
                            onClick={() => onSelectScan(item.scanId!)}
                          >
                            View
                          </button>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </>
      )}

      {activeFinding && (
        <FindingDetailModal
          finding={activeFinding}
          onClose={() => setActiveFinding(null)}
          onStatusChanged={(updated) => {
            setRecentFindings((prev) => prev.map((f) => (f.id === updated.id ? updated : f)));
            setActiveFinding(updated);
            loadOverviewData();
          }}
        />
      )}
    </div>
  );
};
