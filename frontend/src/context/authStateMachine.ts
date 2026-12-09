import type { AuthStatus, User } from '../types/auth';

export const AUTH_UNAVAILABLE_MESSAGE = 'Authentication is temporarily unavailable.';

export interface AuthSnapshot {
  status: AuthStatus;
  user: User | null;
  csrfToken: string | null;
  error: string | null;
}

export interface AuthErrorShape {
  status?: number;
  isTimeout?: boolean;
  name?: string;
  message?: string;
}

/**
 * Maps an authentication check failure into an explicit, fail-closed auth state.
 * Never treats 503, 5xx, timeouts, or network failures as authenticated.
 */
export function resolveAuthFailureSnapshot(err: unknown): AuthSnapshot {
  const errObj = (err || {}) as AuthErrorShape;
  const httpStatus = errObj.status;

  // Missing, expired, invalid, or revoked session
  if (httpStatus === 401) {
    return {
      status: 'unauthenticated',
      user: null,
      csrfToken: null,
      error: null,
    };
  }

  // Deactivated or locked account
  if (httpStatus === 403) {
    return {
      status: 'unauthenticated',
      user: null,
      csrfToken: null,
      error: err instanceof Error && err.message ? err.message : 'Access denied.',
    };
  }

  // 503 auth disabled, 502/504 gateway timeout, 500 server error, network error, or request timeout
  return {
    status: 'unavailable',
    user: null,
    csrfToken: null,
    error: AUTH_UNAVAILABLE_MESSAGE,
  };
}

export interface AuthControllerDeps {
  fetchCurrentUser: (options: { signal: AbortSignal }) => Promise<User>;
  onStateChange: (snapshot: AuthSnapshot) => void;
  onCsrfTokenChange?: (token: string | null) => void;
}

/**
 * Framework-agnostic authentication initialization state machine.
 * Guarantees:
 * - Bounded execution (loading always resolves via success, failure, or abort/timeout)
 * - In-flight deduplication for concurrent mount / StrictMode checks
 * - Monotonic request sequencing to prevent out-of-order race conditions
 * - Safe unmount guard so stale/unmounted callbacks do not mutate React state
 */
export class AuthSessionController {
  private deps: AuthControllerDeps;
  private mounted = true;
  private seq = 0;
  private inFlightPromise: Promise<void> | null = null;
  private activeAbortController: AbortController | null = null;
  private snapshot: AuthSnapshot = {
    status: 'loading',
    user: null,
    csrfToken: null,
    error: null,
  };

  constructor(deps: AuthControllerDeps) {
    this.deps = deps;
  }

  getSnapshot(): AuthSnapshot {
    return this.snapshot;
  }

  setMounted(isMounted: boolean): void {
    this.mounted = isMounted;
  }

  abortActive(): void {
    if (this.activeAbortController) {
      this.activeAbortController.abort();
      this.activeAbortController = null;
    }
    this.inFlightPromise = null;
  }

  private commit(next: AuthSnapshot): void {
    this.snapshot = next;
    this.deps.onCsrfTokenChange?.(next.csrfToken);
    if (this.mounted) {
      this.deps.onStateChange(next);
    }
  }

  async initialize(force = false): Promise<void> {
    if (!force && this.inFlightPromise) {
      return this.inFlightPromise;
    }

    if (force && this.activeAbortController) {
      this.activeAbortController.abort();
      this.activeAbortController = null;
      this.inFlightPromise = null;
    }

    const requestSeq = ++this.seq;
    const controller = new AbortController();
    this.activeAbortController = controller;

    if (this.snapshot.status !== 'loading') {
      this.commit({
        status: 'loading',
        user: null,
        csrfToken: null,
        error: null,
      });
    }

    const run = (async () => {
      try {
        const currentUser = await this.deps.fetchCurrentUser({ signal: controller.signal });
        if (requestSeq !== this.seq) {
          return;
        }
        if (!currentUser || !currentUser.id) {
          this.commit({
            status: 'unauthenticated',
            user: null,
            csrfToken: null,
            error: null,
          });
          return;
        }
        this.commit({
          status: 'authenticated',
          user: currentUser,
          csrfToken: currentUser.csrf_token || null,
          error: null,
        });
      } catch (err: unknown) {
        // Ignore abort only if this request was superseded by a newer request
        if (requestSeq !== this.seq) {
          return;
        }
        const nextSnapshot = resolveAuthFailureSnapshot(err);
        this.commit(nextSnapshot);
      } finally {
        if (requestSeq === this.seq) {
          this.inFlightPromise = null;
          if (this.activeAbortController === controller) {
            this.activeAbortController = null;
          }
        }
      }
    })();

    this.inFlightPromise = run;
    return run;
  }

  setAuthenticatedUser(user: User): void {
    this.seq++;
    this.abortActive();
    this.commit({
      status: 'authenticated',
      user,
      csrfToken: user.csrf_token || null,
      error: null,
    });
  }

  setUnavailable(errorMessage = AUTH_UNAVAILABLE_MESSAGE): void {
    this.seq++;
    this.abortActive();
    this.commit({
      status: 'unavailable',
      user: null,
      csrfToken: null,
      error: errorMessage,
    });
  }

  clearSession(): void {
    this.seq++;
    this.abortActive();
    this.commit({
      status: 'unauthenticated',
      user: null,
      csrfToken: null,
      error: null,
    });
  }
}
