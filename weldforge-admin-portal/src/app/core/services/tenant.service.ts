import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';
import { map } from 'rxjs/operators';
import { environment } from '../../../environments/environment';

export type SocialProviderType =
  | 'GOOGLE'
  | 'MICROSOFT'
  | 'GITHUB'
  | 'FACEBOOK'
  | 'APPLE'
  | 'LINKEDIN'
  | 'TWITTER'
  | 'HUAWEI';

export const SUPPORTED_PROVIDERS: SocialProviderType[] = [
  'GOOGLE', 'MICROSOFT', 'GITHUB', 'FACEBOOK', 'APPLE', 'LINKEDIN', 'TWITTER', 'HUAWEI'
];

export interface Tenant {
  id: number;
  slug: string;
  name: string;
  displayName?: string;
  enabled: boolean;
  registrationEnabled?: boolean;
  passwordRecoveryEnabled?: boolean;
  emailVerificationRequired?: boolean;
  returnToCallerEnabled?: boolean;
  /** CONF-5.5. Advertised in IdP metadata as WantAuthnRequestsSigned. */
  samlWantAuthnRequestsSigned?: boolean;
  branding?: Record<string, unknown> | null;
  /**
   * Per-tenant password rule overrides. Null/absent inherits the deployment
   * baseline, and absent keys inherit individually.
   *
   * Overrides may only TIGHTEN the baseline — a weaker value is stored and then
   * ignored, which is why the UI shows the effective result beside it. See
   * docs/password-policy-spec.md.
   */
  passwordPolicy?: PasswordPolicyOverride | null;

  /**
   * Access-token lifetime in MILLISECONDS; null inherits the deployment
   * default. Stored in ms, so it is edited in ms -- converting in the form
   * is how an off-by-1000 gets shipped.
   */
  accessTtlMs?: number | null;
  /** Refresh-token lifetime in MILLISECONDS; null inherits. */
  refreshTtlMs?: number | null;
  /** Extra claims merged into every token this tenant issues. */
  customClaims?: Record<string, unknown> | null;
  /**
   * Space-separated email domains allowed to sign in; blank is unrestricted.
   * Also checked against the provider's hosted-domain claim where it sends one.
   */
  allowedEmailDomains?: string | null;
  /** Where identity-proofing challenges are sent. */
  contactEmail?: string | null;
  /** Set when the tenant passed identity proofing. Read-only here. */
  verifiedAt?: string | null;
  verifiedByUserId?: number | null;
}

/**
 * The writable subset of a password policy. Every field is optional: omitting
 * one inherits it from the deployment baseline.
 *
 * `breachCheckEnabled` is deliberately absent — breach screening is
 * deployment-wide, not per tenant.
 */
export interface PasswordPolicyOverride {
  minLength?: number;
  maxLength?: number;
  requireUppercase?: boolean;
  requireLowercase?: boolean;
  requireDigit?: boolean;
  requireSymbol?: boolean;
}

/** A fully-resolved policy — the deployment baseline, or a tenant's effective rules. */
export interface ResolvedPasswordPolicy {
  minLength: number;
  maxLength: number;
  requireUppercase: boolean;
  requireLowercase: boolean;
  requireDigit: boolean;
  requireSymbol: boolean;
}

export interface SocialProvider {
  id?: number;
  tenantId?: number;
  provider: SocialProviderType;
  displayName?: string;
  clientId: string;
  clientSecret?: string;
  scopes?: string;
  enabled: boolean;
  /**
   * Space-separated RFC 8176 methods ASSERTED for sessions from this provider
   * (V71). Asserted, not verified: Google returns no `amr` claim, so this is a
   * trust decision about the upstream rather than an observation. Blank means
   * assert nothing, which is the default and every pre-V71 row.
   */
  assertedAmr?: string;
  /**
   * Space-separated Google `hd` (hosted domain) values required of a sign-in.
   * Mandatory whenever assertedAmr claims `hwk` or `swk` -- two-factor is a
   * property of a Google account, not of the provider, but it can be enforced
   * for a Workspace domain where the user cannot switch it off.
   */
  requiredHd?: string;
  /**
   * MICROSOFT only: space-separated Entra ID directory (tenant) ids allowed
   * to sign in. Blank admits any directory, which is what Microsoft's
   * multi-tenant `/common` endpoint does on its own (WF-4).
   */
  allowedTids?: string;
  registrationId?: string;
  /** Read-only: last 4 chars of the saved secret ("saved, ending in 4f2a"), never the value (WF-38). */
  clientSecretHint?: string;
  /** Read-only: credentials refused; sign-in withholds it until a Test connection clears it (WF-38). */
  broken?: boolean;
  /** Read-only ISO timestamp of the last successful Test connection, or absent (WF-38). */
  lastVerifiedAt?: string;
  /** UI-only transient: a Test connection is in flight for this row. Never sent. */
  testing?: boolean;
}

export type SamlBinding = 'POST' | 'REDIRECT';

export interface SamlProvider {
  id?: number;
  tenantId?: number;
  providerKey: string;
  displayName?: string;
  idpEntityId?: string;
  idpSsoUrl?: string;
  idpSloUrl?: string;
  ssoBinding?: SamlBinding;
  /** PEM-encoded X.509 cert. Write-only on update — leave blank to keep the existing value. */
  idpSigningCertificate?: string;
  nameIdFormat?: string;
  emailAttribute?: string;
  nameAttribute?: string;
  wantAssertionsSigned?: boolean;
  wantAuthnRequestSigned?: boolean;
  enabled: boolean;
  registrationId?: string;
  loginUrl?: string;
  spMetadataUrl?: string;
}

/** How the admin portal renders one {@link ProviderField}. Mirrors the backend enum. */
export type ProviderFieldKind = 'text' | 'select' | 'number' | 'boolean' | 'textarea' | 'file';

/**
 * One input a provider type asks a tenant admin to fill in (WF-37). The portal
 * draws the whole configuration form from a descriptor's field list, so a
 * per-type special case (Microsoft's directory ids, Google's hosted domain) is
 * a field with {@link showWhen} rather than code on the screen.
 */
export interface ProviderField {
  key: string;
  label: string;
  kind: ProviderFieldKind;
  secret: boolean;
  required: boolean;
  pattern?: string;
  options?: string[];
  help?: string;
  /** Guard such as `type == microsoft`; absent means always shown. */
  showWhen?: string;
}

export interface ProviderVerify {
  supported: boolean;
  summary?: string;
}

/** A provider type declaring itself in code — the server builds these (WF-37). */
export interface ProviderDescriptor {
  kind: string;
  type: string;
  name: string;
  summary?: string;
  docsUrl?: string;
  capabilities: Record<string, unknown>;
  fields: ProviderField[];
  verify: ProviderVerify;
}

/** Where a home-realm routing rule points (WF-40). */
export type SignInTargetKind = 'SAML' | 'SOCIAL';

/**
 * One home-realm-discovery rule (WF-40): an email domain routed straight to a
 * named provider on the sign-in page, first match by rank. `targetRef` is the
 * SAML providerKey or the social provider type.
 */
export interface SignInRule {
  id?: number;
  rank?: number;
  emailDomain: string;
  targetKind: SignInTargetKind;
  targetRef: string;
  enabled?: boolean;
  /** UI-only transient: a draft row being edited. Never sent. */
  _draft?: boolean;
}

@Injectable({ providedIn: 'root' })
export class TenantService {
  private url = `${environment.apiBaseUrl}/api/admin/tenants`;
  private publicUrl = `${environment.apiBaseUrl}/api/auth/tenants`;

  constructor(private http: HttpClient) {}

  list(): Observable<Tenant[]> {
    return this.http.get<Tenant[]>(this.url);
  }

  get(id: number): Observable<Tenant> {
    return this.http.get<Tenant>(`${this.url}/${id}`);
  }

  create(t: Partial<Tenant>): Observable<Tenant> {
    return this.http.post<Tenant>(this.url, t);
  }

  update(id: number, t: Partial<Tenant>): Observable<Tenant> {
    return this.http.put<Tenant>(`${this.url}/${id}`, t);
  }

  delete(id: number): Observable<void> {
    return this.http.delete<void>(`${this.url}/${id}`);
  }

  /**
   * The deployment-wide password baseline, before any tenant override.
   * Fetched once so the UI can show an administrator why a weakening override
   * had no effect — tenant policies may only tighten.
   */
  passwordPolicyBaseline(): Observable<ResolvedPasswordPolicy> {
    return this.http.get<ResolvedPasswordPolicy>(
      `${environment.apiBaseUrl}/api/admin/password-policy/baseline`);
  }

  /**
   * A tenant's effective rules — baseline with its override applied, already
   * resolved by the server. Public endpoint, and the same one the login and
   * register forms read, so what the admin sees here is exactly what a user
   * will be told.
   */
  effectivePasswordPolicy(slug: string): Observable<ResolvedPasswordPolicy> {
    return this.http.get<ResolvedPasswordPolicy>(
      `${this.publicUrl}/${encodeURIComponent(slug)}/password-policy`);
  }

  /**
   * The code-side catalogue of provider types for a kind (WF-37) — the fields
   * each type asks for, so the portal renders its form without per-type code.
   * Pure metadata, the same for every tenant; carries no secret value.
   */
  providerTypes(kind: string): Observable<ProviderDescriptor[]> {
    return this.http.get<ProviderDescriptor[]>(
      `${environment.apiBaseUrl}/api/admin/provider-types`, { params: { kind } });
  }

  listProviders(tenantId: number): Observable<SocialProvider[]> {
    return this.http.get<SocialProvider[]>(`${this.url}/${tenantId}/social-providers`);
  }

  upsertProvider(tenantId: number, provider: SocialProvider): Observable<SocialProvider> {
    return this.http.post<SocialProvider>(`${this.url}/${tenantId}/social-providers`, provider);
  }

  deleteProvider(tenantId: number, provider: SocialProviderType): Observable<void> {
    return this.http.delete<void>(`${this.url}/${tenantId}/social-providers/${provider}`);
  }

  /**
   * Run Test connection for a provider (WF-38). Returns the updated provider:
   * a success clears broken and stamps lastVerifiedAt; a failure marks it broken.
   */
  testProvider(tenantId: number, provider: SocialProviderType): Observable<SocialProvider> {
    return this.http.post<SocialProvider>(
      `${this.url}/${tenantId}/social-providers/${provider}/test-connection`, {});
  }

  publicProviders(slug: string): Observable<SocialProvider[]> {
    return this.http.get<SocialProvider[]>(`${this.publicUrl}/${slug}/social-providers`);
  }

  // ---- Sign-in routing rules (home-realm discovery, WF-40) --------

  listSignInRules(tenantId: number): Observable<SignInRule[]> {
    return this.http.get<SignInRule[]>(`${this.url}/${tenantId}/signin-rules`);
  }

  upsertSignInRule(tenantId: number, rule: SignInRule): Observable<SignInRule> {
    return this.http.post<SignInRule>(`${this.url}/${tenantId}/signin-rules`, rule);
  }

  deleteSignInRule(tenantId: number, ruleId: number): Observable<void> {
    return this.http.delete<void>(`${this.url}/${tenantId}/signin-rules/${ruleId}`);
  }

  /**
   * "Try it": which rule wins for an email, without a live sign-in. The server
   * answers 204 (→ null here) when no rule matches, meaning "show the normal list".
   */
  previewSignInRule(tenantId: number, email: string): Observable<SignInRule | null> {
    return this.http.get<SignInRule>(`${this.url}/${tenantId}/signin-rules/preview`,
      { params: { email }, observe: 'response' }).pipe(
        map(resp => resp.status === 204 ? null : resp.body));
  }

  // ---- SAML providers ---------------------------------------------

  listSamlProviders(tenantId: number): Observable<SamlProvider[]> {
    return this.http.get<SamlProvider[]>(`${this.url}/${tenantId}/saml-providers`);
  }

  upsertSamlProvider(tenantId: number, provider: SamlProvider): Observable<SamlProvider> {
    return this.http.post<SamlProvider>(`${this.url}/${tenantId}/saml-providers`, provider);
  }

  deleteSamlProvider(tenantId: number, providerKey: string): Observable<void> {
    return this.http.delete<void>(`${this.url}/${tenantId}/saml-providers/${providerKey}`);
  }
}
