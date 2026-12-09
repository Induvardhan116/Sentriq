import React from 'react';
import { Database, Server, Clock, Cpu, CheckCircle2, XCircle, AlertTriangle } from 'lucide-react';
import { SystemHealth } from '../types/system';

interface SystemStatusCardProps {
  health: SystemHealth | null;
  error: string | null;
  latencyMs: number;
}

export const SystemStatusCard: React.FC<SystemStatusCardProps> = ({
  health,
  error,
  latencyMs,
}) => {
  const isConnected = !!health;
  const isHealthy = health?.status === 'healthy';
  const isDbConnected = health?.database === 'connected';

  return (
    <div className="surface-card">
      <div className="card-header">
        <div className="card-title-group">
          <Server size={18} color="var(--accent-cyan)" />
          <h2 className="card-title">Platform Service Status</h2>
        </div>
        <span
          className={`badge ${
            !isConnected ? 'badge-rose' : isHealthy ? 'badge-emerald' : 'badge-amber'
          }`}
        >
          {isConnected ? (isHealthy ? 'Healthy' : 'Degraded') : 'Unavailable'}
        </span>
      </div>

      {error && (
        <div className="alert-banner alert-danger">
          <AlertTriangle size={16} />
          <span>Health check failed: {error}</span>
        </div>
      )}

      <div className="diagnostic-list">
        <div className="diagnostic-item">
          <div className="diagnostic-label">
            <Server size={15} />
            <span>API Service</span>
          </div>
          <div className="diagnostic-value">
            {isConnected ? (
              <span style={{ color: 'var(--accent-emerald)', display: 'flex', alignItems: 'center', gap: '6px' }}>
                <CheckCircle2 size={14} /> Connected
              </span>
            ) : (
              <span style={{ color: 'var(--accent-rose)', display: 'flex', alignItems: 'center', gap: '6px' }}>
                <XCircle size={14} /> Unreachable
              </span>
            )}
          </div>
        </div>

        <div className="diagnostic-item">
          <div className="diagnostic-label">
            <Database size={15} />
            <span>Primary Database</span>
          </div>
          <div className="diagnostic-value">
            {isDbConnected ? (
              <span style={{ color: 'var(--accent-emerald)', display: 'flex', alignItems: 'center', gap: '6px' }}>
                <CheckCircle2 size={14} /> Connected
              </span>
            ) : (
              <span style={{ color: 'var(--accent-rose)', display: 'flex', alignItems: 'center', gap: '6px' }}>
                <XCircle size={14} /> Disconnected
              </span>
            )}
          </div>
        </div>

        <div className="diagnostic-item">
          <div className="diagnostic-label">
            <Clock size={15} />
            <span>Response Latency</span>
          </div>
          <div className="diagnostic-value">
            {isConnected ? `${latencyMs} ms` : '—'}
          </div>
        </div>

        <div className="diagnostic-item">
          <div className="diagnostic-label">
            <Cpu size={15} />
            <span>Platform Release</span>
          </div>
          <div className="diagnostic-value">
            {health ? `v${health.version} (${health.environment})` : '—'}
          </div>
        </div>

        <div className="diagnostic-item">
          <div className="diagnostic-label">
            <Clock size={15} />
            <span>Last Checked</span>
          </div>
          <div className="diagnostic-value" style={{ fontSize: '0.75rem' }}>
            {health ? new Date(health.timestamp).toLocaleTimeString() : '—'}
          </div>
        </div>
      </div>
    </div>
  );
};
