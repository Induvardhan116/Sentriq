export interface User {
  id: string;
  email: string;
  full_name?: string | null;
  avatar_url?: string | null;
  is_active: boolean;
  is_verified?: boolean;
  is_superuser: boolean;
  created_at: string;
  csrf_token?: string;
}

export type AuthStatus = 'loading' | 'authenticated' | 'unauthenticated' | 'unavailable';

export interface LoginPayload {
  email: string;
  password: string;
}

export interface RegisterPayload {
  email: string;
  password: string;
  full_name?: string;
}

export interface ProfileUpdatePayload {
  full_name?: string;
  avatar_url?: string;
}

export interface PasswordResetRequestPayload {
  email: string;
}

export interface PasswordResetConfirmPayload {
  token: string;
  new_password: string;
}

export interface EmailVerificationConfirmPayload {
  token: string;
}

export interface AuthResponse extends User {
  csrf_token: string;
}

export interface AuthContextType {
  user: User | null;
  authStatus: AuthStatus;
  authError: string | null;
  isLoading: boolean;
  isAuthenticated: boolean;
  authAvailable: boolean;
  csrfToken: string | null;
  login: (credentials: LoginPayload) => Promise<void>;
  register: (payload: RegisterPayload) => Promise<void>;
  logout: () => Promise<void>;
  refreshUser: (force?: boolean) => Promise<void>;
}
