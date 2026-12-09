import React, { useState, useEffect, useCallback } from 'react';
import {
  ScanSearch,
  Plus,
  RefreshCw,
  Trash2,
  Play,
  X,
  FileCode,
  Upload,
  AlertTriangle,
  ShieldCheck,
} from 'lucide-react';
import {
  Repository,
  RepoFinding,
  RepoScanType,
} from '../types/repository';
import {
  fetchRepositories,
  deleteRepository,
  triggerRepoScan,
  fetchRepoFindings,
  updateRepoFindingStatus,
  isAuthStatusError,
} from '../services/api';
import { ConnectRepoModal } from './ConnectRepoModal';
import { AuthRequiredState } from './AuthRequiredState';
import { useAuth } from '../context/AuthContext';

export const RepoSecurityView: React.FC = () => {
  const { authStatus } = useAuth();
  const [repos, setRepos] = useState<Repository[]>([]);
  const [loading, setLoading] = useState(true);
  const [authBlocked, setAuthBlocked] = useState(false);
  const [authDisabledError, setAuthDisabledError] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Modals state
  const [isConnectOpen, setIsConnectOpen] = useState(false);
  const [selectedRepo, setSelectedRepo] = useState<Repository | null>(null);
  const [repoFindings, setRepoFindings] = useState<RepoFinding[]>([]);
  const [loadingFindings, setLoadingFindings] = useState(false);
  const [findingTypeFilter, setFindingTypeFilter] = useState<RepoScanType | 'all'>('all');
  const [scanningRepoId, setScanningRepoId] = useState<string | null>(null);
  const [confirmDeleteRepoId, setConfirmDeleteRepoId] = useState<string | null>(null);

  // Manual/uploaded code scan modal state (replaces hardcoded demo payload)
  const [scanModalRepo, setScanModalRepo] = useState<Repository | null>(null);
  const [scanFilesMap, setScanFilesMap] = useState<Record<string, string>>({});
  const [manualFilePath, setManualFilePath] = useState('');
  const [manualFileContent, setManualFileContent] = useState('');
  const [scanModalError, setScanModalError] = useState<string | null>(null);

  // Triage state
  const [triageFinding, setTriageFinding] = useState<RepoFinding | null>(null);
  const [triageStatus, setTriageStatus] = useState<'resolved' | 'accepted_risk' | 'false_positive'>('resolved');
  const [triageJustification, setTriageJustification] = useState('');
  const [triageUpdating, setTriageUpdating] = useState(false);
  const [triageError, setTriageError] = useState<string | null>(null);

  const loadRepos = useCallback(async () => {
    if (authStatus === 'loading') return;
    if (authStatus === 'unauthenticated' || authStatus === 'unavailable') {
      setRepos([]);
      setAuthBlocked(true);
      setAuthDisabledError(authStatus === 'unavailable');
      setLoading(false);
      return;
    }

    setLoading(true);
    setError(null);
    setAuthBlocked(false);
    setAuthDisabledError(false);
    try {
      const data = await fetchRepositories();
      setRepos(data);
    } catch (err: unknown) {
      const status = (err as { status?: number })?.status;
      if (isAuthStatusError(err)) {
        setAuthBlocked(true);
        setAuthDisabledError(status === 503);
      } else {
        const msg = err instanceof Error ? err.message : 'Failed to retrieve repositories';
        setError(msg);
      }
    } finally {
      setLoading(false);
    }
  }, [authStatus]);

  useEffect(() => {
    loadRepos();
  }, [loadRepos]);

  const loadFindings = useCallback(async (repoId: string) => {
    setLoadingFindings(true);
    try {
      const data = await fetchRepoFindings(repoId);
      setRepoFindings(data);
    } catch (err) {
      console.error('Failed to load repo findings:', err);
      setRepoFindings([]);
    } finally {
      setLoadingFindings(false);
    }
  }, []);

  const handleSelectRepoToInspect = (repo: Repository) => {
    setSelectedRepo(repo);
    setFindingTypeFilter('all');
    loadFindings(repo.id);
  };

  const handleOpenScanModal = (repo: Repository) => {
    setScanModalRepo(repo);
    setScanFilesMap({});
    setManualFilePath('');
    setManualFileContent('');
    setScanModalError(null);
  };

  const handleUploadScanFiles = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const fileList = e.target.files;
    if (!fileList || fileList.length === 0) return;
    const nextFiles: Record<string, string> = { ...scanFilesMap };
    for (const file of Array.from(fileList)) {
      try {
        const text = await file.text();
        nextFiles[file.name] = text;
      } catch {
        setScanModalError(`Unable to read file: ${file.name}`);
      }
    }
    setScanFilesMap(nextFiles);
    e.target.value = '';
  };

  const handleAddManualSnippet = () => {
    if (!manualFilePath.trim() || !manualFileContent.trim()) {
      setScanModalError('Provide both a relative file path and source content.');
      return;
    }
    setScanFilesMap((prev) => ({
      ...prev,
      [manualFilePath.trim()]: manualFileContent,
    }));
    setManualFilePath('');
    setManualFileContent('');
    setScanModalError(null);
  };

  const handleRunScanSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!scanModalRepo) return;
    const filesToScan = { ...scanFilesMap };
    if (manualFilePath.trim() && manualFileContent.trim()) {
      filesToScan[manualFilePath.trim()] = manualFileContent;
    }
    if (Object.keys(filesToScan).length === 0) {
      setScanModalError('Upload at least one source or manifest file (or paste a file snippet) to analyze.');
      return;
    }

    setScanningRepoId(scanModalRepo.id);
    setScanModalError(null);
    try {
      await triggerRepoScan(scanModalRepo.id, filesToScan, scanModalRepo.default_branch);
      const finishedRepoId = scanModalRepo.id;
      setScanModalRepo(null);
      await loadRepos();
      if (selectedRepo?.id === finishedRepoId) {
        await loadFindings(finishedRepoId);
      }
    } catch (err) {
      setScanModalError(err instanceof Error ? err.message : 'Repository scan failed.');
    } finally {
      setScanningRepoId(null);
    }
  };

  const handleDeleteRepo = async (repoId: string) => {
    try {
      await deleteRepository(repoId);
      setRepos((prev) => prev.filter((r) => r.id !== repoId));
      if (selectedRepo?.id === repoId) {
        setSelectedRepo(null);
      }
      setConfirmDeleteRepoId(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete repository');
    }
  };

  const handleConfirmTriage = async () => {
    if (!triageFinding) return;
    if ((triageStatus === 'accepted_risk' || triageStatus === 'false_positive') && !triageJustification.trim()) {
      setTriageError('A justification rationale is mandatory for accepted risk and false positive status.');
      return;
    }

    setTriageUpdating(true);
    setTriageError(null);
    try {
      const updated = await updateRepoFindingStatus(triageFinding.id, {
        status: triageStatus,
        justification: triageJustification.trim() || undefined,
      });
      setRepoFindings((prev) => prev.map((f) => (f.id === updated.id ? updated : f)));
      setTriageFinding(null);
      setTriageJustification('');
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to update finding status';
      setTriageError(msg);
    } finally {
      setTriageUpdating(false);
    }
  };

  const getScoreColor = (score: number) => {
    if (score >= 90) return 'var(--accent-emerald)';
    if (score >= 75) return 'var(--accent-cyan)';
    if (score >= 50) return 'var(--accent-amber)';
    return 'var(--accent-rose)';
  };

  const filteredFindings = repoFindings.filter((f) => {
    if (findingTypeFilter === 'all') return true;
    return f.scan_type === findingTypeFilter;
  });

  return (
    <div className="repo-security-view" style={{ display: 'flex', flexDirection: 'column', gap: '22px' }}>
      {/* Header Banner */}
      <section className="hero-card" style={{ marginBottom: '0' }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <div className="brand-logo-badge" style={{ width: '38px', height: '38px' }}>
              <ScanSearch size={22} color="var(--accent-cyan)" />
            </div>
            <div>
              <h1 className="hero-title" style={{ fontSize: '1.4rem' }}>
                Source Code Repository Security (SAST & SCA)
              </h1>
              <p className="hero-subtitle" style={{ fontSize: '0.84rem' }}>
                Automated Secret Detection, Static Application Security Testing, and Dependency Vulnerability Audits.
              </p>
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <button
            className="btn-primary"
            onClick={() => setIsConnectOpen(true)}
            style={{ fontSize: '0.8rem', padding: '7px 14px', display: 'inline-flex', alignItems: 'center', gap: '6px' }}
          >
            <Plus size={14} />
            <span>Connect Repository</span>
          </button>
        </div>
      </section>

      {authBlocked ? (
        <AuthRequiredState
          authDisabled={authDisabledError}
          onRetry={loadRepos}
          description={
            authDisabledError
              ? 'Authentication is currently disabled on this environment. Connected repositories and SAST findings are protected.'
              : 'Sign in to connect repositories, submit source files for SAST/SCA scanning, and triage findings.'
          }
        />
      ) : (
      <>
      <div className="alert-banner alert-info">
        <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: '2px' }} />
        <span>
          <strong>Upload-Based Code Analysis:</strong> Automated remote Git cloning is not enabled on this deployment. Use <strong>Analyze Files</strong> on any connected repository to upload local source files or manifests for SAST, secret detection, and dependency scanning.
        </span>
      </div>

      {/* KPI Cards */}
      {(() => {
        const scannedRepos = repos.filter((r) => r.last_scanned_at !== null);
        const avgPosture =
          scannedRepos.length > 0
            ? Math.round(
                scannedRepos.reduce((acc, r) => acc + r.latest_posture_score, 0) /
                  scannedRepos.length
              )
            : null;
        return (
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '12px' }}>
            <div className="surface-card" style={{ padding: '16px' }}>
              <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', fontWeight: 700 }}>REPOSITORIES</div>
              <div style={{ fontSize: '1.8rem', fontWeight: 800, fontFamily: 'var(--font-mono)', marginTop: '4px' }}>
                {repos.length}
              </div>
            </div>
            <div className="surface-card" style={{ padding: '16px' }}>
              <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', fontWeight: 700 }}>SCANNED REPOSITORIES</div>
              <div style={{ fontSize: '1.8rem', fontWeight: 800, fontFamily: 'var(--font-mono)', color: 'var(--accent-cyan)', marginTop: '4px' }}>
                {scannedRepos.length}
              </div>
            </div>
            <div className="surface-card" style={{ padding: '16px' }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)', fontWeight: 700 }}>AVG POSTURE SCORE</span>
                <ShieldCheck size={16} color="var(--accent-emerald)" />
              </div>
              <div style={{ fontSize: '1.8rem', fontWeight: 800, fontFamily: 'var(--font-mono)', color: avgPosture !== null ? getScoreColor(avgPosture) : 'var(--text-muted)', marginTop: '4px' }}>
                {avgPosture !== null ? `${avgPosture}/100` : '—'}
              </div>
            </div>
            <div className="surface-card" style={{ padding: '16px' }}>
              <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', fontWeight: 700 }}>INSPECTED FINDINGS</div>
              <div style={{ fontSize: '1.8rem', fontWeight: 800, fontFamily: 'var(--font-mono)', color: 'var(--text-primary)', marginTop: '4px' }}>
                {selectedRepo ? repoFindings.length : '—'}
              </div>
            </div>
          </div>
        );
      })()}

      {/* Error state */}
      {error && (
        <div
          style={{
            padding: '12px 16px',
            borderRadius: '8px',
            backgroundColor: 'rgba(244, 63, 94, 0.1)',
            border: '1px solid rgba(244, 63, 94, 0.3)',
            color: 'var(--accent-rose)',
            fontSize: '0.82rem',
          }}
        >
          {error}
        </div>
      )}

      {/* Repositories Grid */}
      {loading ? (
        <div style={{ padding: '60px', textAlign: 'center', color: 'var(--text-muted)' }}>
          <RefreshCw size={24} className="spin" style={{ margin: '0 auto 12px' }} />
          <p style={{ fontSize: '0.86rem' }}>Loading repositories...</p>
        </div>
      ) : repos.length === 0 ? (
        <div className="surface-card" style={{ padding: '60px 20px', textAlign: 'center' }}>
          <ScanSearch size={36} color="var(--text-muted)" style={{ margin: '0 auto 12px' }} />
          <p style={{ fontWeight: 600, color: 'var(--text-primary)', marginBottom: '4px' }}>
            No repositories connected yet
          </p>
          <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginBottom: '18px' }}>
            Connect a Git repository to begin continuous SAST analysis, secret leakage detection, and dependency checks.
          </p>
          <button className="btn-primary" onClick={() => setIsConnectOpen(true)}>
            Connect Repository
          </button>
        </div>
      ) : (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(340px, 1fr))', gap: '14px' }}>
          {repos.map((repo) => {
            const isScanning = scanningRepoId === repo.id;
            return (
              <div
                key={repo.id}
                className="surface-card"
                style={{
                  padding: '20px',
                  display: 'flex',
                  flexDirection: 'column',
                  justifyContent: 'space-between',
                  border: selectedRepo?.id === repo.id ? '1px solid var(--accent-cyan)' : undefined,
                }}
              >
                <div>
                  <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between' }}>
                    <div>
                      <h3 style={{ fontSize: '1rem', fontWeight: 700, color: 'var(--text-primary)', margin: 0 }}>
                        {repo.name}
                      </h3>
                      <div style={{ fontSize: '0.74rem', color: 'var(--text-muted)', marginTop: '2px' }}>
                        {repo.full_name} &bull; branch: <code>{repo.default_branch}</code>
                      </div>
                    </div>
                    <span
                      style={{
                        fontSize: '1.2rem',
                        fontWeight: 800,
                        fontFamily: 'var(--font-mono)',
                        color: getScoreColor(repo.latest_posture_score),
                      }}
                    >
                      {repo.latest_posture_score}
                      <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>/100</span>
                    </span>
                  </div>

                  <div style={{ fontSize: '0.74rem', color: 'var(--text-secondary)', marginTop: '12px' }}>
                    <div style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      <span style={{ color: 'var(--text-muted)' }}>Clone URL: </span>
                      <code>{repo.clone_url}</code>
                    </div>
                    {repo.languages && (
                      <div style={{ marginTop: '4px' }}>
                        <span style={{ color: 'var(--text-muted)' }}>Languages: </span>
                        <span>{repo.languages}</span>
                      </div>
                    )}
                  </div>
                </div>

                <div
                  style={{
                    marginTop: '16px',
                    paddingTop: '12px',
                    borderTop: '1px solid var(--border-subtle)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                  }}
                >
                  <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>
                    {repo.last_scanned_at
                      ? `Scanned ${new Date(repo.last_scanned_at).toLocaleDateString()}`
                      : 'Never scanned'}
                  </span>

                  <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      className="btn-secondary"
                      onClick={() => handleOpenScanModal(repo)}
                      disabled={isScanning}
                      style={{ padding: '5px 10px', fontSize: '0.74rem', display: 'inline-flex', alignItems: 'center', gap: '4px' }}
                    >
                      <Play size={12} className={isScanning ? 'spin' : ''} />
                      <span>{isScanning ? 'Scanning...' : 'Analyze Files'}</span>
                    </button>

                    <button
                      type="button"
                      className="btn-primary"
                      onClick={() => handleSelectRepoToInspect(repo)}
                      style={{ padding: '5px 10px', fontSize: '0.74rem' }}
                    >
                      Inspect
                    </button>

                    {confirmDeleteRepoId === repo.id ? (
                      <>
                        <button
                          type="button"
                          className="btn-danger"
                          onClick={() => handleDeleteRepo(repo.id)}
                          style={{ padding: '5px 8px', fontSize: '0.72rem' }}
                        >
                          Confirm
                        </button>
                        <button
                          type="button"
                          className="btn-secondary"
                          onClick={() => setConfirmDeleteRepoId(null)}
                          style={{ padding: '5px 8px', fontSize: '0.72rem' }}
                        >
                          Cancel
                        </button>
                      </>
                    ) : (
                      <button
                        type="button"
                        className="btn-secondary"
                        onClick={() => setConfirmDeleteRepoId(repo.id)}
                        style={{ padding: '5px 8px', color: 'var(--accent-rose)', borderColor: 'rgba(244, 63, 94, 0.3)' }}
                        title="Delete Repository"
                        aria-label={`Delete ${repo.name}`}
                      >
                        <Trash2 size={13} />
                      </button>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Inspected Repository Findings Drawer / Modal */}
      {selectedRepo && (
        <div className="surface-card" style={{ padding: '20px', marginTop: '10px' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '16px', flexWrap: 'wrap', gap: '10px' }}>
            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <h2 style={{ fontSize: '1.15rem', fontWeight: 700, color: 'var(--text-primary)', margin: 0 }}>
                  Findings for {selectedRepo.name} ({repoFindings.length})
                </h2>
                <span className="badge badge-cyan" style={{ fontSize: '0.74rem' }}>
                  Score {selectedRepo.latest_posture_score}/100
                </span>
              </div>
              <p style={{ fontSize: '0.76rem', color: 'var(--text-muted)', margin: '4px 0 0' }}>
                Source code vulnerabilities, leaked secrets, and outdated dependencies.
              </p>
            </div>

            {/* Filter buttons */}
            <div style={{ display: 'flex', gap: '6px' }}>
              {(['all', 'secret', 'sast', 'sca'] as const).map((type) => (
                <button
                  key={type}
                  className={`btn-secondary ${findingTypeFilter === type ? 'active' : ''}`}
                  onClick={() => setFindingTypeFilter(type)}
                  style={{
                    padding: '4px 10px',
                    fontSize: '0.74rem',
                    borderColor: findingTypeFilter === type ? 'var(--accent-cyan)' : 'var(--border-subtle)',
                    color: findingTypeFilter === type ? 'var(--accent-cyan)' : 'var(--text-secondary)',
                    textTransform: 'uppercase',
                  }}
                >
                  {type}
                </button>
              ))}
            </div>
          </div>

          {loadingFindings ? (
            <div style={{ padding: '40px', textAlign: 'center', color: 'var(--text-muted)' }}>
              <RefreshCw size={20} className="spin" style={{ margin: '0 auto 8px' }} />
              <p style={{ fontSize: '0.8rem' }}>Loading repository findings...</p>
            </div>
          ) : filteredFindings.length === 0 ? (
            <div style={{ padding: '40px', textAlign: 'center', color: 'var(--text-muted)', fontSize: '0.82rem' }}>
              No findings discovered matching this filter. Run a scan to inspect the codebase.
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              {filteredFindings.map((f) => (
                <div
                  key={f.id}
                  style={{
                    padding: '14px 16px',
                    borderRadius: '8px',
                    backgroundColor: 'var(--bg-card)',
                    border: '1px solid var(--border-subtle)',
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: '12px' }}>
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                        <span className={`badge ${f.severity === 'critical' ? 'badge-rose' : f.severity === 'high' ? 'badge-rose' : 'badge-amber'}`}>
                          {f.severity.toUpperCase()}
                        </span>
                        <span className="badge badge-cyan" style={{ fontSize: '0.7rem' }}>
                          {f.scan_type.toUpperCase()}
                        </span>
                        {f.cwe && <span className="nav-link-badge" style={{ fontSize: '0.7rem' }}>{f.cwe}</span>}
                        {f.cve && <span className="nav-link-badge" style={{ fontSize: '0.7rem' }}>{f.cve}</span>}
                        <span style={{ fontWeight: 700, color: 'var(--text-primary)', fontSize: '0.88rem' }}>
                          {f.title}
                        </span>
                      </div>

                      <div style={{ fontSize: '0.74rem', color: 'var(--text-muted)', marginTop: '4px', display: 'flex', alignItems: 'center', gap: '6px' }}>
                        <FileCode size={13} />
                        <code>{f.file_path}{f.line_number ? `:${f.line_number}` : ''}</code>
                      </div>
                    </div>

                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      <span className={`badge ${f.status === 'resolved' ? 'badge-emerald' : f.status === 'open' ? 'badge-rose' : 'badge-cyan'}`}>
                        {f.status.replace('_', ' ').toUpperCase()}
                      </span>
                      <button
                        type="button"
                        className="btn-secondary"
                        onClick={() => {
                          setTriageFinding(f);
                          setTriageStatus('resolved');
                          setTriageJustification('');
                          setTriageError(null);
                        }}
                        style={{ padding: '3px 8px', fontSize: '0.72rem' }}
                      >
                        Triage
                      </button>
                    </div>
                  </div>

                  <p style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', margin: '8px 0 0' }}>
                    {f.description}
                  </p>

                  {f.snippet && (
                    <pre
                      className="code-block"
                      style={{
                        margin: '8px 0 0',
                        fontSize: '0.74rem',
                        padding: '6px 10px',
                        maxHeight: '100px',
                        overflowX: 'auto',
                      }}
                    >
                      {f.snippet}
                    </pre>
                  )}

                  {f.remediation && (
                    <div style={{ fontSize: '0.74rem', color: 'var(--accent-emerald)', marginTop: '8px' }}>
                      <strong>Remediation: </strong>
                      <span>{f.remediation}</span>
                    </div>
                  )}

                  {f.justification && (
                    <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', marginTop: '6px' }}>
                      <em>Rationale: {f.justification}</em>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Connect Repo Modal */}
      <ConnectRepoModal
        isOpen={isConnectOpen}
        onClose={() => setIsConnectOpen(false)}
        onRepoCreated={(newRepo) => {
          setRepos((prev) => [newRepo, ...prev]);
          handleSelectRepoToInspect(newRepo);
        }}
      />

      {/* Triage Dialog */}
      {triageFinding && (
        <div className="modal-backdrop">
          <div className="modal-container" style={{ maxWidth: '480px' }}>
            <div className="modal-header">
              <h2 className="modal-title">Triage Finding</h2>
              <button className="modal-close-btn" onClick={() => setTriageFinding(null)}>
                <X size={16} />
              </button>
            </div>
            <div className="modal-form">
              <p style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', margin: 0 }}>
                {triageFinding.title} &bull; <code>{triageFinding.file_path}</code>
              </p>

              <div className="form-group">
                <label className="form-label">Resolution Status</label>
                <select
                  className="form-input"
                  value={triageStatus}
                  onChange={(e) => setTriageStatus(e.target.value as any)}
                >
                  <option value="resolved">Resolved</option>
                  <option value="accepted_risk">Accepted Risk</option>
                  <option value="false_positive">False Positive</option>
                </select>
              </div>

              {(triageStatus === 'accepted_risk' || triageStatus === 'false_positive') && (
                <div className="form-group">
                  <label className="form-label">
                    Justification <span style={{ color: 'var(--accent-rose)' }}>* Required</span>
                  </label>
                  <textarea
                    className="form-input"
                    rows={2}
                    placeholder="Enter security review justification or compensating control..."
                    value={triageJustification}
                    onChange={(e) => setTriageJustification(e.target.value)}
                    required
                  />
                </div>
              )}

              {triageError && (
                <div style={{ color: 'var(--accent-rose)', fontSize: '0.76rem' }}>
                  {triageError}
                </div>
              )}

              <div className="modal-actions">
                <button type="button" className="btn-secondary" onClick={() => setTriageFinding(null)}>
                  Cancel
                </button>
                <button
                  type="button"
                  className="btn-primary"
                  onClick={handleConfirmTriage}
                  disabled={triageUpdating}
                >
                  {triageUpdating ? 'Saving...' : 'Update Status'}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Upload / Paste Code Scan Modal */}
      {scanModalRepo && (
        <div className="modal-backdrop" onClick={() => setScanModalRepo(null)}>
          <div className="modal-container" style={{ maxWidth: '640px' }} onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div>
                <h2 className="modal-title">Analyze Source Files: {scanModalRepo.name}</h2>
                <p className="modal-subtitle">
                  Upload local source files or manifests to run SAST, secret detection, and dependency checks.
                </p>
              </div>
              <button type="button" className="modal-close-btn" onClick={() => setScanModalRepo(null)} aria-label="Close modal">
                <X size={18} />
              </button>
            </div>
            <form onSubmit={handleRunScanSubmit} className="modal-form">
              {scanModalError && (
                <div className="alert-banner alert-danger">
                  <AlertTriangle size={15} />
                  <span>{scanModalError}</span>
                </div>
              )}

              <div>
                <label className="form-label" style={{ display: 'block', marginBottom: '6px' }}>
                  Upload Files from Computer
                </label>
                <label
                  className="btn-secondary"
                  style={{ display: 'inline-flex', alignItems: 'center', gap: '8px', cursor: 'pointer' }}
                >
                  <Upload size={14} />
                  <span>Select Source / Manifest Files</span>
                  <input
                    type="file"
                    multiple
                    onChange={handleUploadScanFiles}
                    style={{ display: 'none' }}
                  />
                </label>
              </div>

              {Object.keys(scanFilesMap).length > 0 && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                  <span className="form-label">Queued Files ({Object.keys(scanFilesMap).length})</span>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
                    {Object.keys(scanFilesMap).map((fname) => (
                      <span
                        key={fname}
                        className="badge badge-cyan"
                        style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}
                      >
                        {fname}
                        <button
                          type="button"
                          onClick={() => {
                            const copy = { ...scanFilesMap };
                            delete copy[fname];
                            setScanFilesMap(copy);
                          }}
                          style={{ background: 'none', border: 'none', color: 'inherit', cursor: 'pointer', padding: 0 }}
                          aria-label={`Remove ${fname}`}
                        >
                          <X size={12} />
                        </button>
                      </span>
                    ))}
                  </div>
                </div>
              )}

              <div className="form-grid-2">
                <div className="form-group">
                  <label className="form-label">Or Add File Path Manually</label>
                  <input
                    type="text"
                    className="form-input"
                    placeholder="e.g. src/app.py or package.json"
                    value={manualFilePath}
                    onChange={(e) => setManualFilePath(e.target.value)}
                  />
                </div>
                <div className="form-group" style={{ justifyContent: 'flex-end' }}>
                  <button type="button" className="btn-secondary" onClick={handleAddManualSnippet}>
                    Stage Snippet
                  </button>
                </div>
              </div>

              <div className="form-group">
                <label className="form-label">File Content</label>
                <textarea
                  rows={6}
                  className="form-input"
                  style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem' }}
                  placeholder="Paste source code or manifest contents..."
                  value={manualFileContent}
                  onChange={(e) => setManualFileContent(e.target.value)}
                />
              </div>

              <div className="modal-actions">
                <button type="button" className="btn-secondary" onClick={() => setScanModalRepo(null)}>
                  Cancel
                </button>
                <button type="submit" className="btn-primary" disabled={scanningRepoId === scanModalRepo.id}>
                  <Play size={14} />
                  <span>{scanningRepoId === scanModalRepo.id ? 'Scanning...' : 'Run Security Scan'}</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
      </>
      )}
    </div>
  );
};
