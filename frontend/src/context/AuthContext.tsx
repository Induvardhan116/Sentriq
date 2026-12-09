import React, { createContext, useContext, useState, useEffect, useCallback, useRef } from 'react';
import type { User, AuthStatus, LoginPayload, RegisterPayload, AuthContextType } from '../types/auth';
import { authLogin, authRegister, authLogout, authGetMe, setMemoryCsrfToken } from '../services/api';
import { AuthSessionController, AUTH_UNAVAILABLE_MESSAGE } from './authStateMachine';

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<User | null>(null);
  const [authStatus, setAuthStatus] = useState<AuthStatus>('loading');
  const [authError, setAuthError] = useState<string | null>(null);
  const [csrfToken, setCsrfTokenState] = useState<string | null>(null);

  const controllerRef = useRef<AuthSessionController | null>(null);
  const unmountTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  if (!controllerRef.current) {
    controllerRef.current = new AuthSessionController({
      fetchCurrentUser: ({ signal }) => authGetMe({ signal }),
      onCsrfTokenChange: (token) => {
        setMemoryCsrfToken(token);
      },
      onStateChange: (snapshot) => {
        setAuthStatus(snapshot.status);
        setUser(snapshot.user);
        setCsrfTokenState(snapshot.csrfToken);
        setAuthError(snapshot.error);
      },
    });
  }

  const refreshUser = useCallback(async (force = false) => {
    await controllerRef.current!.initialize(force);
  }, []);

  // Restore authenticated session once on mount, with unmount cleanup & StrictMode deduplication
  useEffect(() => {
    if (unmountTimerRef.current) {
      clearTimeout(unmountTimerRef.current);
      unmountTimerRef.current = null;
    }

    const controller = controllerRef.current!;
    controller.setMounted(true);
    controller.initialize(false);

    return () => {
      controller.setMounted(false);
      // Defer abort by one tick so React StrictMode synchronous remount shares the single request,
      // while genuine unmounts abort cleanly without leaking network calls.
      unmountTimerRef.current = setTimeout(() => {
        unmountTimerRef.current = null;
        controller.abortActive();
      }, 0);
    };
  }, []);

  const login = async (credentials: LoginPayload) => {
    try {
      const response = await authLogin(credentials);
      controllerRef.current!.setAuthenticatedUser(response);
    } catch (err: unknown) {
      const status = (err as { status?: number })?.status;
      if (status === 503 || status === 504) {
        controllerRef.current!.setUnavailable(AUTH_UNAVAILABLE_MESSAGE);
      }
      throw err;
    }
  };

  const register = async (payload: RegisterPayload) => {
    try {
      const response = await authRegister(payload);
      controllerRef.current!.setAuthenticatedUser(response);
    } catch (err: unknown) {
      const status = (err as { status?: number })?.status;
      if (status === 503 || status === 504) {
        controllerRef.current!.setUnavailable(AUTH_UNAVAILABLE_MESSAGE);
      }
      throw err;
    }
  };

  const logout = async () => {
    setAuthStatus('loading');
    try {
      await authLogout();
    } catch {
      // Ignore network errors on logout to ensure local state clears
    } finally {
      controllerRef.current!.clearSession();
      window.location.hash = '#/login';
    }
  };

  const value: AuthContextType = {
    user,
    authStatus,
    authError,
    isLoading: authStatus === 'loading',
    isAuthenticated: authStatus === 'authenticated' && Boolean(user),
    authAvailable: authStatus !== 'unavailable',
    csrfToken,
    login,
    register,
    logout,
    refreshUser,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
};

export function useAuth(): AuthContextType {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
}
