import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  buildApiUrl,
  authLogin,
  authRegister,
  authGetMe,
  createApiError,
  triggerScan,
  downloadAuthenticatedReport,
  DEFAULT_REQUEST_TIMEOUT_MS,
  LONG_REQUEST_TIMEOUT_MS,
  AUTH_INIT_TIMEOUT_MS,
} from './api.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

describe('API URL Construction: buildApiUrl', () => {
  it('returns path as-is for empty local development base', () => {
    assert.equal(buildApiUrl('', '/api/projects'), '/api/projects');
    assert.equal(buildApiUrl('', '/api/scans/scan-123'), '/api/scans/scan-123');
  });

  it('ensures leading slash if missing with empty base', () => {
    assert.equal(buildApiUrl('', 'api/system/health'), '/api/system/health');
  });

  it('resolves relative paths for all authentication workflows when base is empty', () => {
    assert.equal(buildApiUrl('', '/api/auth/register'), '/api/auth/register');
    assert.equal(buildApiUrl('', '/api/auth/login'), '/api/auth/login');
    assert.equal(buildApiUrl('', '/api/auth/logout'), '/api/auth/logout');
    assert.equal(buildApiUrl('', '/api/auth/me'), '/api/auth/me');
    assert.equal(buildApiUrl('', '/api/auth/profile'), '/api/auth/profile');
    assert.equal(buildApiUrl('', '/api/auth/password-reset/request'), '/api/auth/password-reset/request');
    assert.equal(buildApiUrl('', '/api/auth/password-reset/confirm'), '/api/auth/password-reset/confirm');
    assert.equal(buildApiUrl('', '/api/auth/verify-email/request'), '/api/auth/verify-email/request');
    assert.equal(buildApiUrl('', '/api/auth/verify-email/confirm'), '/api/auth/verify-email/confirm');
    assert.equal(buildApiUrl('', '/api/auth/github'), '/api/auth/github');
    assert.equal(buildApiUrl('', '/api/auth/github/callback'), '/api/auth/github/callback');
  });

  it('correctly constructs URL when base ends in /api', () => {
    assert.equal(
      buildApiUrl('https://api.sentriq.example/api', '/api/scans/scan-abc'),
      'https://api.sentriq.example/api/scans/scan-abc'
    );
  });

  it('correctly constructs URL when base ends in /api/', () => {
    assert.equal(
      buildApiUrl('https://api.sentriq.example/api/', '/api/scans/scan-abc'),
      'https://api.sentriq.example/api/scans/scan-abc'
    );
  });

  it('correctly constructs URL when base does not include /api', () => {
    assert.equal(
      buildApiUrl('https://api.sentriq.example', '/api/scans/scan-abc'),
      'https://api.sentriq.example/api/scans/scan-abc'
    );
  });

  it('correctly constructs URL when base does not include /api but has trailing slash', () => {
    assert.equal(
      buildApiUrl('https://api.sentriq.example/', '/api/scans/scan-abc'),
      'https://api.sentriq.example/api/scans/scan-abc'
    );
  });
});

describe('Vercel Reverse Proxy Configuration: vercel.json', () => {
  it('validates vercel.json exists and configures same-origin /api rewrite to Render', () => {
    const vercelConfigPath = path.resolve(__dirname, '../../vercel.json');
    assert.ok(fs.existsSync(vercelConfigPath), 'frontend/vercel.json must exist');

    const configContent = fs.readFileSync(vercelConfigPath, 'utf-8');
    const config = JSON.parse(configContent);

    assert.ok(Array.isArray(config.rewrites), 'rewrites must be an array');
    const apiRewrite = config.rewrites.find(
      (r: { source: string; destination: string }) => r.source === '/api/:path*'
    );
    assert.ok(apiRewrite, 'Rewrite for /api/:path* must be configured');
    assert.equal(
      apiRewrite.destination,
      'https://sentriq.onrender.com/api/:path*',
      'Rewrite must proxy to the Render backend origin preserving :path*'
    );
  });

  it('validates vercel.json configures SPA routing fallback while excluding /api', () => {
    const vercelConfigPath = path.resolve(__dirname, '../../vercel.json');
    const config = JSON.parse(fs.readFileSync(vercelConfigPath, 'utf-8'));

    assert.ok(Array.isArray(config.rewrites), 'rewrites must be an array');
    const spaRewrite = config.rewrites.find(
      (r: { source: string; destination: string }) => r.destination === '/index.html'
    );
    assert.ok(spaRewrite, 'SPA fallback rewrite to /index.html must be configured');

    const spaRegex = new RegExp(`^${spaRewrite.source}$`);

    // Verify client routes route to SPA fallback
    assert.ok(spaRegex.test('/login'), '/login must route to SPA');
    assert.ok(spaRegex.test('/register'), '/register must route to SPA');
    assert.ok(spaRegex.test('/overview'), '/overview must route to SPA');
    assert.ok(spaRegex.test('/settings'), '/settings must route to SPA');
    assert.ok(spaRegex.test('/projects/proj-123'), '/projects/* must route to SPA');

    // Verify API routes are NEVER matched by the SPA fallback
    assert.ok(!spaRegex.test('/api'), '/api must not match SPA fallback');
    assert.ok(!spaRegex.test('/api/'), '/api/ must not match SPA fallback');
    assert.ok(!spaRegex.test('/api/auth/login'), '/api/auth/login must not match SPA fallback');
    assert.ok(!spaRegex.test('/api/system/health'), '/api/system/health must not match SPA fallback');
  });

  it('validates vercel.json includes essential HTTP security headers', () => {
    const vercelConfigPath = path.resolve(__dirname, '../../vercel.json');
    const config = JSON.parse(fs.readFileSync(vercelConfigPath, 'utf-8'));

    assert.ok(Array.isArray(config.headers), 'headers must be an array');
    const globalHeaderRule = config.headers.find(
      (h: { source: string }) => h.source === '/(.*)'
    );
    assert.ok(globalHeaderRule, 'Global header rule for /(.*) must exist');

    const headerMap = Object.fromEntries(
      globalHeaderRule.headers.map((h: { key: string; value: string }) => [h.key, h.value])
    );

    assert.equal(headerMap['X-Content-Type-Options'], 'nosniff');
    assert.equal(headerMap['X-Frame-Options'], 'DENY');
    assert.equal(headerMap['Referrer-Policy'], 'strict-origin-when-cross-origin');
  });
});

describe('Authentication API: HTTP 503 and Error Handling', () => {
  it('Login with HTTP 503 displays the friendly message', async () => {
    const originalFetch = globalThis.fetch;
    try {
      globalThis.fetch = (async () => {
        return {
          ok: false,
          status: 503,
          statusText: 'Service Unavailable',
          json: async () => ({ detail: 'Authentication is currently disabled for production safety...' }),
        } as Response;
      }) as typeof fetch;

      await assert.rejects(
        async () => {
          await authLogin({ email: 'analyst@sentriq.io', password: 'Password123!' });
        },
        {
          name: 'Error',
          message: 'Authentication is temporarily unavailable. Please try again later.',
        }
      );
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('Registration with HTTP 503 displays the friendly message', async () => {
    const originalFetch = globalThis.fetch;
    try {
      globalThis.fetch = (async () => {
        return {
          ok: false,
          status: 503,
          statusText: 'Service Unavailable',
          json: async () => ({ detail: 'Authentication is currently disabled for production safety...' }),
        } as Response;
      }) as typeof fetch;

      await assert.rejects(
        async () => {
          await authRegister({ email: 'newuser@sentriq.io', password: 'Password123!' });
        },
        {
          name: 'Error',
          message: 'Authentication is temporarily unavailable. Please try again later.',
        }
      );
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('Preserves backend error details for other HTTP errors (e.g. 401 Unauthorized)', async () => {
    const originalFetch = globalThis.fetch;
    try {
      globalThis.fetch = (async () => {
        return {
          ok: false,
          status: 401,
          statusText: 'Unauthorized',
          json: async () => ({ detail: 'Invalid email or password.' }),
        } as Response;
      }) as typeof fetch;

      await assert.rejects(
        async () => {
          await authLogin({ email: 'analyst@sentriq.io', password: 'wrongpassword' });
        },
        {
          name: 'Error',
          message: 'Invalid email or password.',
        }
      );
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('Preserves backend error details for validation errors (e.g. 400 Bad Request)', async () => {
    const originalFetch = globalThis.fetch;
    try {
      globalThis.fetch = (async () => {
        return {
          ok: false,
          status: 400,
          statusText: 'Bad Request',
          json: async () => ({ detail: 'Password must be at least 10 characters.' }),
        } as Response;
      }) as typeof fetch;

      await assert.rejects(
        async () => {
          await authRegister({ email: 'invalid@sentriq.io', password: 'short' });
        },
        {
          name: 'Error',
          message: 'Password must be at least 10 characters.',
        }
      );
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('Successful login returns user and CSRF token', async () => {
    const originalFetch = globalThis.fetch;
    try {
      globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            id: 'user-123',
            email: 'analyst@sentriq.io',
            full_name: 'Security Analyst',
            is_active: true,
            is_verified: true,
            is_superuser: false,
            created_at: '2026-01-01T00:00:00Z',
            csrf_token: 'csrf-secret-token-xyz',
          }),
        } as Response;
      }) as typeof fetch;

      const user = await authLogin({ email: 'analyst@sentriq.io', password: 'ValidPassword123!' });
      assert.equal(user.id, 'user-123');
      assert.equal(user.email, 'analyst@sentriq.io');
      assert.equal(user.csrf_token, 'csrf-secret-token-xyz');
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});

describe('Session Initialization API: authGetMe timeout and status handling', () => {
  it('Preserves status 401 on missing or invalid session cookie', async () => {
    const originalFetch = globalThis.fetch;
    try {
      globalThis.fetch = (async () => {
        return {
          ok: false,
          status: 401,
          statusText: 'Unauthorized',
          json: async () => ({ detail: 'Authentication required. No valid session cookie found.' }),
        } as Response;
      }) as typeof fetch;

      await assert.rejects(
        async () => {
          await authGetMe();
        },
        (err: unknown) => {
          const e = err as { name?: string; status?: number; message?: string };
          assert.equal(e.name, 'Error');
          assert.equal(e.status, 401);
          return true;
        }
      );
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('Preserves status 403 on deactivated or locked account', async () => {
    const originalFetch = globalThis.fetch;
    try {
      globalThis.fetch = (async () => {
        return {
          ok: false,
          status: 403,
          statusText: 'Forbidden',
          json: async () => ({ detail: 'User account is deactivated.' }),
        } as Response;
      }) as typeof fetch;

      await assert.rejects(
        async () => {
          await authGetMe();
        },
        (err: unknown) => {
          const e = err as { status?: number; message?: string };
          assert.equal(e.status, 403);
          assert.equal(e.message, 'User account is deactivated.');
          return true;
        }
      );
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('Returns status 503 with friendly unavailable message when auth is disabled', async () => {
    const originalFetch = globalThis.fetch;
    try {
      globalThis.fetch = (async () => {
        return {
          ok: false,
          status: 503,
          statusText: 'Service Unavailable',
          json: async () => ({ detail: 'Authentication disabled' }),
        } as Response;
      }) as typeof fetch;

      await assert.rejects(
        async () => {
          await authGetMe();
        },
        (err: unknown) => {
          const e = err as { status?: number; message?: string };
          assert.equal(e.status, 503);
          assert.equal(e.message, 'Authentication is temporarily unavailable.');
          return true;
        }
      );
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('Aborts and rejects with timeout error when backend hangs past timeoutMs', async () => {
    const originalFetch = globalThis.fetch;
    try {
      globalThis.fetch = ((_input: RequestInfo | URL, init?: RequestInit) => {
        return new Promise((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            const abortErr = new Error('The operation was aborted.');
            abortErr.name = 'AbortError';
            reject(abortErr);
          });
        });
      }) as typeof fetch;

      await assert.rejects(
        async () => {
          await authGetMe({ timeoutMs: 25 });
        },
        (err: unknown) => {
          const e = err as { status?: number; isTimeout?: boolean; message?: string };
          assert.equal(e.status, 504);
          assert.equal(e.isTimeout, true);
          return true;
        }
      );
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('createApiError preserves Error name while attaching status and timeout flags', () => {
    const err = createApiError('Timed out', 504, true);
    assert.equal(err.name, 'Error');
    assert.equal(err.status, 504);
    assert.equal(err.isTimeout, true);
  });

  it('Configures bounded auth timeout while allowing longer scan/export timeouts', () => {
    assert.equal(AUTH_INIT_TIMEOUT_MS, 8000);
    assert.ok(DEFAULT_REQUEST_TIMEOUT_MS >= 30000);
    assert.ok(LONG_REQUEST_TIMEOUT_MS >= 60000);
  });

  it('triggerScan preserves HTTP status on error responses', async () => {
    const originalFetch = globalThis.fetch;
    try {
      globalThis.fetch = (async () => {
        return {
          ok: false,
          status: 403,
          statusText: 'Forbidden',
          json: async () => ({ detail: 'Email verification required.' }),
        } as Response;
      }) as typeof fetch;

      await assert.rejects(
        async () => {
          await triggerScan('proj-1');
        },
        (err: unknown) => {
          const e = err as { status?: number; message?: string };
          assert.equal(e.status, 403);
          assert.equal(e.message, 'Email verification required.');
          return true;
        }
      );
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('downloadAuthenticatedReport preserves HTTP status on failure', async () => {
    const originalFetch = globalThis.fetch;
    try {
      globalThis.fetch = (async () => {
        return {
          ok: false,
          status: 401,
          statusText: 'Unauthorized',
          json: async () => ({ detail: 'Authentication required.' }),
        } as Response;
      }) as typeof fetch;

      await assert.rejects(
        async () => {
          await downloadAuthenticatedReport('/api/reports/export/pdf', 'report.pdf');
        },
        (err: unknown) => {
          const e = err as { status?: number; message?: string };
          assert.equal(e.status, 401);
          assert.equal(e.message, 'Authentication required.');
          return true;
        }
      );
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
