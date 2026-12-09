import React, { useState } from 'react';
import { Lock, ShieldAlert, ArrowRight, RefreshCw, Home } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { navigate } from '../utils/routing';
import { AUTH_UNAVAILABLE_MESSAGE } from '../context/authStateMachine';

interface AuthRequiredStateProps {
  title?: string;
  description?: string;
  authDisabled?: boolean;
  hideOverviewButton?: boolean;
  onRetry?: () => void | Promise<void>;
}

export const AuthRequiredState: React.FC<AuthRequiredStateProps> = ({
  title,
  description,
  authDisabled,
  hideOverviewButton = false,
  onRetry,
}) => {
  const { authStatus, authError, refreshUser } = useAuth();
  const [retrying, setRetrying] = useState(false);

  const isDisabled = authDisabled ?? authStatus === 'unavailable';

  const handleRetry = async () => {
    if (retrying) return;
    setRetrying(true);
    try {
      await refreshUser(true);
      if (onRetry) {
        await onRetry();
      }
    } finally {
      setRetrying(false);
    }
  };

  return (
    <div className="empty-state" style={{ padding: '44px 28px' }}>
      <div
        style={{
          width: '48px',
          height: '48px',
          borderRadius: '10px',
          background: isDisabled ? 'rgba(245, 158, 11, 0.12)' : 'rgba(59, 130, 246, 0.12)',
          border: `1px solid ${isDisabled ? 'rgba(245, 158, 11, 0.3)' : 'rgba(59, 130, 246, 0.3)'}`,
          display: 'inline-flex',
          alignItems: 'center',
          justifyContent: 'center',
          marginBottom: '16px',
          color: isDisabled ? '#fbbf24' : '#60a5fa',
        }}
      >
        {isDisabled ? <ShieldAlert size={22} /> : <Lock size={22} />}
      </div>

      <h3
        style={{
          fontSize: '1.05rem',
          fontWeight: 600,
          color: 'var(--text-primary)',
          margin: '0 0 8px 0',
        }}
      >
        {title || (isDisabled ? AUTH_UNAVAILABLE_MESSAGE : 'Sign In Required')}
      </h3>

      <p
        style={{
          fontSize: '0.88rem',
          color: 'var(--text-secondary)',
          maxWidth: '480px',
          margin: '0 auto 20px auto',
          lineHeight: 1.55,
        }}
      >
        {description ||
          (isDisabled
            ? authError ||
              `${AUTH_UNAVAILABLE_MESSAGE} Protected tenant data cannot be displayed without an active authenticated session.`
            : 'Sign in with an authorized Sentriq account to view protected workspace security data and manage assessments.')}
      </p>

      <div style={{ display: 'flex', justifyContent: 'center', gap: '10px', flexWrap: 'wrap' }}>
        {!isDisabled && (
          <button
            type="button"
            className="btn-primary"
            onClick={() => navigate({ view: 'login' })}
          >
            <span>Sign In</span>
            <ArrowRight size={15} />
          </button>
        )}
        <button
          type="button"
          className={isDisabled ? 'btn-primary' : 'btn-secondary'}
          onClick={handleRetry}
          disabled={retrying}
        >
          <RefreshCw size={14} className={retrying ? 'spin' : undefined} />
          <span>{retrying ? 'Retrying...' : 'Retry'}</span>
        </button>
        {!hideOverviewButton && (
          <button
            type="button"
            className="btn-secondary"
            onClick={() => navigate({ view: 'overview' })}
          >
            <Home size={14} />
            <span>Return to Overview</span>
          </button>
        )}
      </div>
    </div>
  );
};
