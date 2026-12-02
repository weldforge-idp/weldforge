import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable, catchError, map, of, tap } from 'rxjs';
import { environment } from '../../../environments/environment';
import { TokenRefreshScheduler } from './token-refresh.scheduler';
import { AccessTokenStore } from './access-token-store';
import { sharedRefresh } from '../session-refresh';

export type MfaFactorType = 'TOTP' | 'WEBAUTHN';

export interface AuthResponse {
  token?: string;
  expiresIn?: number;
  mfaRequired?: boolean;
  mfaChallengeToken?: string;
  availableFactors?: MfaFactorType[];
}

export interface LoginCredentials {
  identifier: string;
  password: string;
}

@Injectable({ providedIn: 'root' })
export class AuthService {
  private url = `${environment.apiBaseUrl}/api/auth`;

  constructor(
    private http: HttpClient,
    private scheduler: TokenRefreshScheduler,
    private tokenStore: AccessTokenStore,
  ) {
    // The access token now lives only in memory (WF-15), so a page reload
    // starts with none and isLoggedIn() is false until adoptCookieSession()
    // refreshes from the httpOnly cookie -- which schedules the next proactive
    // refresh as it stores the fresh token. There is nothing to pick up here.
  }

  isLoggedIn(): boolean {
    return !!this.tokenStore.get();
  }

  /**
   * Pick up a session that exists only as cookies.
   *
   * Every other way into this application ends in a JSON body with a token
   * in it, which is why isLoggedIn() can be a localStorage read. A social
   * sign-in does not: it ends as a 302 from the OAuth2 callback, and a
   * redirect has no body for the SPA to read. The server had minted the
   * session and set the cookies correctly; the portal simply never learned
   * about it, sent the user to /login, and they signed in with Google again
   * -- a loop with no error anywhere, on either side.
   *
   * It stayed hidden while a token from some earlier password login was
   * still in localStorage, and appeared the moment Logout cleared it.
   *
   * One POST /api/auth/refresh against the rotating cookie answers the
   * question. A signed-out visitor pays one 401 for it on a cold load;
   * the interceptor does not retry /refresh, so it cannot recurse.
   *
   * Through sharedRefresh, never refreshSession directly. The cookie is
   * single-use and a second concurrent redemption is read as theft, which
   * revokes the family and kills the session. See sharedRefresh.
   */
  adoptCookieSession(): Observable<boolean> {
    return sharedRefresh(this.http).pipe(
      tap(res => this.storeIfAccess(res)),
      map(res => !!res?.token),
      catchError(() => of(false)),
    );
  }

  login(credentials: LoginCredentials): Observable<AuthResponse> {
    return this.http.post<AuthResponse>(`${this.url}/login`, credentials).pipe(
      tap(res => this.storeIfAccess(res))
    );
  }

  verifyMfa(body: {
    challengeToken: string;
    type: MfaFactorType;
    code?: string;
    backupCode?: string;
    webauthnResponse?: string;
  }): Observable<AuthResponse> {
    return this.http.post<AuthResponse>(`${this.url}/mfa/verify`, body).pipe(
      tap(res => this.storeIfAccess(res))
    );
  }

  register(body: { name: string; email: string; password: string }): Observable<AuthResponse> {
    return this.http.post<AuthResponse>(`${this.url}/register`, body).pipe(
      tap(res => this.storeIfAccess(res))
    );
  }

  /**
   * Request a password-reset email. `returnTo` is the base64url OIDC
   * continuation carried over from the login page — when present the backend
   * stores it (validated same-origin) so the reset can send the user back
   * into the original flow.
   */
  forgotPassword(email: string, returnTo?: string): Observable<{ message: string }> {
    const body: { email: string; returnTo?: string } = { email };
    if (returnTo) body.returnTo = returnTo;
    return this.http.post<{ message: string }>(`${this.url}/forgot-password`, body);
  }

  /**
   * Complete a password reset. The response carries `returnTo` only when the
   * reset began inside an app flow and the tenant has return-to-caller on —
   * the caller then sends the user back to the sign-in screen with it.
   */
  resetPassword(token: string, newPassword: string, email?: string): Observable<{ message: string; returnTo?: string }> {
    // email is sent when the user supplies it; the server requires it only when
    // the link is an invitation (it must match the address it was sent to).
    const body: Record<string, string> = { token, newPassword };
    if (email && email.trim()) body['email'] = email.trim();
    return this.http.post<{ message: string; returnTo?: string }>(
      `${this.url}/reset-password`, body);
  }

  verifyEmail(token: string): Observable<{ message: string }> {
    return this.http.post<{ message: string }>(`${this.url}/verify-email`, { token });
  }

  resendVerification(email: string): Observable<{ message: string }> {
    return this.http.post<{ message: string }>(`${this.url}/resend-verification`, { email });
  }

  /**
   * The tenant's enabled social providers, from the public pre-login endpoint.
   *
   * Used to decide whether to render a social button at all. A button that
   * cannot work is worse than no button, so the page asks rather than
   * assuming Google is configured.
   */
  socialProviders(slug: string): Observable<Array<{ provider: string; displayName?: string }>> {
    return this.http.get<Array<{ provider: string; displayName?: string }>>(
        `${environment.apiBaseUrl}/api/auth/tenants/${encodeURIComponent(slug)}/social-providers`);
  }

  /**
   * Hit POST /api/auth/logout-all to revoke the refresh-token family
   * server-side (so the cookie left in the browser cannot be used to
   * silently rotate a new session), then cancel the proactive refresh
   * timer and clear the local access token. We don't wait on the
   * network call's result before clearing local state — if it fails
   * (network down, server already revoked the family) we still want
   * the user logged out client-side.
   *
   * /logout-all kills every session for the user, not just the current
   * one. That's the right primitive for an admin portal: clicking
   * Logout there is unambiguous "I want to be signed out everywhere".
   */
  logout(): Observable<unknown> {
    const obs = this.http
      .post(`${this.url}/logout-all`, null, { withCredentials: true })
      .pipe(catchError(() => of(null)));
    this.scheduler.cancel();
    this.tokenStore.clear();
    return obs;
  }

  getAccessToken(): string | null {
    return this.tokenStore.get();
  }

  /**
   * Decode the JWT payload (no signature verification — that happens
   * server-side; this is only ever used to drive UI gating). Returns
   * null if the token is missing or unparseable.
   */
  getJwtClaims(): JwtClaims | null {
    const token = this.getAccessToken();
    if (!token) return null;
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    try {
      const json = atob(parts[1].replace(/-/g, '+').replace(/_/g, '/'));
      return JSON.parse(json) as JwtClaims;
    } catch {
      return null;
    }
  }

  /**
   * True when this session may use the admin surface at all.
   *
   * `READ_ONLY` counts: it can look, which is what the admin pages are for.
   * `NONE` does not, and such a session gets only its own Security page --
   * before 2026-09-13 it saw the whole admin nav and learned it had no access
   * from an "Access denied" toast on every page it opened.
   */
  hasAdminAccess(): boolean {
    const c = this.getJwtClaims();
    if (!c) return false;
    if (c.sa === true) return true;
    return c.adm != null && c.adm !== 'NONE';
  }

  /** True when the JWT carries `sa: true` or `adm: SUPER_ADMIN`. */
  isSuperAdmin(): boolean {
    const c = this.getJwtClaims();
    if (!c) return false;
    return c.sa === true || c.adm === 'SUPER_ADMIN';
  }

  /** The tenant slug the JWT was issued against (the user's "home" tenant). */
  getHomeTenantSlug(): string | null {
    return this.getJwtClaims()?.tenant ?? null;
  }

  private storeIfAccess(res: AuthResponse) {
    if (res && res.token && !res.mfaRequired) {
      this.tokenStore.set(res.token);
      this.scheduler.scheduleFromToken(res.token);
    }
  }
}

interface JwtClaims {
  sub?: string;
  tenant?: string;
  tid?: number;
  sa?: boolean;
  adm?: 'NONE' | 'READ_ONLY' | 'TENANT_ADMIN' | 'SUPER_ADMIN';
  exp?: number;
  iat?: number;
}
