import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { TestBed } from '@angular/core/testing';
import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { MatSnackBar } from '@angular/material/snack-bar';
import { of } from 'rxjs';
import { provideAngularQuery, QueryClient } from '@tanstack/angular-query-experimental';

import { TenantsComponent } from './tenants.component';
import { TenantService, Tenant } from '../../core/services/tenant.service';
import { TenantTwilioService } from '../../core/services/tenant-twilio.service';
import { TenantMfaPolicyService } from '../../core/services/tenant-mfa-policy.service';
import { TenantPickerService } from '../../core/services/tenant-picker.service';
import { AuthService } from '../../core/services/auth.service';
import { tenantInterceptor } from '../../core/interceptors/tenant.interceptor';
import { environment } from '../../../environments/environment';

/**
 * Handover requirement 3 (2026-09-11): the OIDC clients and SAML SPs drawn
 * under a tenant's row belong to THAT tenant -- listed, created, rotated and
 * deleted with its slug on the wire, whatever the page-level picker says.
 *
 * Runs the real OidcClientService / SamlIdpService through the real tenant
 * interceptor, so these assert what actually leaves the browser.
 */
describe('TenantsComponent — row-scoped OIDC clients and SAML SPs', () => {
  const OIDC = `${environment.apiBaseUrl}/api/admin/oidc/clients`;
  const SPS = `${environment.apiBaseUrl}/api/admin/saml/service-providers`;
  const rowA: Tenant = { id: 1, slug: 'default', name: 'Default', enabled: true };
  const rowB: Tenant = { id: 9, slug: 'cwvermaak-tech', name: 'CW Vermaak Tech', enabled: true };

  let ctl: HttpTestingController;
  let fixture: import('@angular/core/testing').ComponentFixture<TenantsComponent>;
  let snack: { open: ReturnType<typeof vi.fn> };
  let tenantApi: { update: ReturnType<typeof vi.fn> } & Record<string, any>;
  let picked: string | null;

  type Row = Tenant & Record<string, unknown>;
  type Exposed = {
    ngOnInit(): void;
    tenants(): Row[];
    loadProviders(t: Row): void;
    oidcClientsFor(t: Row): { clientId: string }[];
    samlSpsFor(t: Row): { entityId: string }[];
    createOidcClient(t: Row): void;
    removeOidcClient(t: Row, c: { id?: number; clientId: string }): void;
    rotateOidcSecret(t: Row, c: { id?: number; clientId: string }): void;
    createSamlIdpSp(t: Row): void;
    newOidcClientId: string;
    newOidcRedirects: string;
    newOidcPublic: boolean;
    newOidcWebOrigins: string;
    newOidcRefreshTtl: number | null;
    refreshTtlHint(): string;
    refreshTtlInfo: string;
    webOriginInfo(): string;
    webOriginNote(): string;
    sessionDraft?: unknown;
    humanMs(ms: number | null | undefined): string;
    customClaimsError(t: Row): string | null;
    saveSessionSettings(t: Row): void;
    newOidcPostLogout: string;
    newOidcClient: { name?: string };
    newOidcScopes: string;
    newOidcGrants: string;
    newOidcMaxAge: number;
    newOidcRequirePkce: boolean;
    newOidcRequireMfa: boolean;
    resetNewOidcClient(): void;
    startEditOidc(c: object): void;
    saveEditOidc(t: Row, c: { id?: number; clientId: string; publicClient?: boolean }): void;
    editOidc: { redirects: string; webOrigins: string; postLogout: string; scopes: string; grants: string; refreshTtl: number | null };
    editOidcId: number | null;
    samlIdpDraft: { entityId: string; acsUrl: string; spCertificate?: string; enabled?: boolean };
    resetSamlIdpDraft(): void;
    issuedCredentials(): { tenantId: number; clientId: string; secret: string | null; note: string } | null;
    issuedFor(t: Row): { clientId: string; secret: string | null; note: string } | null;
    secretVisible: { (): boolean; set(v: boolean): void };
    dismissIssued(): void;
  };

  function create(): Exposed {
    TestBed.resetTestingModule();
    snack = { open: vi.fn() };
    TestBed.configureTestingModule({
      imports: [TenantsComponent],
      providers: [
        provideHttpClient(withInterceptors([tenantInterceptor])),
        provideHttpClientTesting(),
        provideAngularQuery(new QueryClient()),
        {
          provide: TenantService, useValue: tenantApi = {
            list: vi.fn().mockReturnValue(of([rowA, rowB])),
            update: vi.fn().mockImplementation((_id: number, patch: object) => of({ ...rowA, ...patch })),
            listProviders: vi.fn().mockReturnValue(of([])),
            listSamlProviders: vi.fn().mockReturnValue(of([])),
            // Called on init to drive the descriptor-rendered social form (WF-37).
            providerTypes: vi.fn().mockReturnValue(of([])),
            // Loaded on row expand for home-realm routing (WF-40).
            listSignInRules: vi.fn().mockReturnValue(of([])),
            // Both are called on init / row expand. Stubbed with the shipped
            // defaults so the password-policy section renders like production.
            passwordPolicyBaseline: vi.fn().mockReturnValue(of({
              minLength: 12, maxLength: 72,
              requireUppercase: false, requireLowercase: false,
              requireDigit: false, requireSymbol: false,
            })),
            effectivePasswordPolicy: vi.fn().mockReturnValue(of({
              minLength: 12, maxLength: 72,
              requireUppercase: false, requireLowercase: false,
              requireDigit: false, requireSymbol: false,
            })),
          },
        },
        { provide: TenantTwilioService, useValue: { get: vi.fn().mockReturnValue(of(null)) } },
        { provide: TenantMfaPolicyService, useValue: { get: vi.fn().mockReturnValue(of(null)) } },
        { provide: TenantPickerService, useValue: { outgoingSlug: () => picked } },
        { provide: AuthService, useValue: { getHomeTenantSlug: () => 'default', isSuperAdmin: () => true } },
        { provide: MatSnackBar, useValue: snack },
      ],
    });
    TestBed.overrideProvider(MatSnackBar, { useValue: snack });
    ctl = TestBed.inject(HttpTestingController);
    fixture = TestBed.createComponent(TenantsComponent);
    const c = fixture.componentInstance as unknown as Exposed;
    c.ngOnInit();
    return c;
  }

  beforeEach(() => {
    // The page-level picker points somewhere else entirely.
    picked = 'intellisuite';
    vi.spyOn(window, 'alert').mockImplementation(() => {});
    vi.spyOn(window, 'confirm').mockReturnValue(true);
  });

  afterEach(() => {
    ctl.verify();
    vi.restoreAllMocks();
  });

  const row = (c: Exposed, slug: string) => c.tenants().find(t => t.slug === slug)!;
  const acting = (slug: string) => ({ headers: { 'X-WF-Acting-Tenant': slug } });

  /** Expand a row and answer its two list calls. */
  function expand(c: Exposed, t: Row, clients: object[] = [], sps: object[] = []) {
    c.loadProviders(t);
    const list = ctl.expectOne(r => r.url === OIDC && r.method === 'GET');
    expect(list.request.headers.get('X-WF-Tenant')).toBe(t.slug);
    list.flush(clients, acting(t.slug));
    const spList = ctl.expectOne(r => r.url === SPS && r.method === 'GET');
    expect(spList.request.headers.get('X-WF-Tenant')).toBe(t.slug);
    spList.flush(sps, acting(t.slug));
  }

  it('loads nothing tenant-scoped on init -- only when a row is expanded', () => {
    create();
    ctl.expectNone(OIDC);
    ctl.expectNone(SPS);
  });

  it('keeps each row\'s lists apart', () => {
    const c = create();
    expand(c, row(c, 'default'), [{ id: 10, clientId: 'wf_client_stray' }]);
    expand(c, row(c, 'cwvermaak-tech'), [{ id: 11, clientId: 'keycrypt' }], [{ id: 3, entityId: 'urn:sp' }]);

    expect(c.oidcClientsFor(row(c, 'default')).map(x => x.clientId)).toEqual(['wf_client_stray']);
    expect(c.oidcClientsFor(row(c, 'cwvermaak-tech')).map(x => x.clientId)).toEqual(['keycrypt']);
    expect(c.samlSpsFor(row(c, 'default'))).toEqual([]);
    expect(c.samlSpsFor(row(c, 'cwvermaak-tech')).map(x => x.entityId)).toEqual(['urn:sp']);
  });

  it("creates an OIDC client in row B's tenant, regardless of the picker", () => {
    const c = create();
    const b = row(c, 'cwvermaak-tech');
    expand(c, b);
    c.newOidcClientId = 'keycrypt';
    c.newOidcRedirects = 'https://keycrypt.cwvermaak.tech/login/oauth2/code/weldforge';

    c.createOidcClient(b);

    const req = ctl.expectOne(r => r.url === OIDC && r.method === 'POST');
    expect(req.request.headers.get('X-WF-Tenant')).toBe('cwvermaak-tech');
    expect(req.request.body.clientId).toBe('keycrypt');
    expect(req.request.body.publicClient).toBe(false);
    expect(req.request.body.requirePkce).toBe(true);
    req.flush({ id: 12, clientId: 'keycrypt', clientSecret: 's3cret' }, acting('cwvermaak-tech'));

    expect(c.oidcClientsFor(b).map(x => x.clientId)).toEqual(['keycrypt']);
    expect(c.oidcClientsFor(row(c, 'default'))).toEqual([]);
    // The secret is revealed in the page, on this row, and never in an alert.
    expect(window.alert).not.toHaveBeenCalled();
    const issued = c.issuedFor(b)!;
    expect(issued.clientId).toBe('keycrypt');
    expect(issued.secret).toBe('s3cret');
    expect(issued.note).toContain('only time the secret is shown');
    expect(c.issuedFor(row(c, 'default'))).toBeNull();
    // Masked until asked for, so a screen-share does not carry it.
    expect(c.secretVisible()).toBe(false);
  });

  it('a public client is sent as public, with PKCE forced on, and no secret is shown', () => {
    const c = create();
    const b = row(c, 'cwvermaak-tech');
    expand(c, b);
    c.newOidcPublic = true;
    c.newOidcRedirects = 'https://spa.example/cb';

    c.createOidcClient(b);

    const req = ctl.expectOne(r => r.url === OIDC && r.method === 'POST');
    expect(req.request.body.publicClient).toBe(true);
    expect(req.request.body.requirePkce).toBe(true);
    req.flush({ id: 13, clientId: 'wf_client_x', publicClient: true }, acting('cwvermaak-tech'));

    const issued = c.issuedFor(b)!;
    expect(issued.secret).toBeNull();
    expect(issued.note).toContain('No secret is issued to a public client');
    expect(issued.note).not.toContain('undefined');
    expect(window.alert).not.toHaveBeenCalled();
  });

  it('a create answered from another tenant is an error, and nothing is added to the row', () => {
    const c = create();
    const b = row(c, 'cwvermaak-tech');
    expand(c, b);
    c.newOidcRedirects = 'https://x.example/cb';

    c.createOidcClient(b);

    ctl.expectOne(r => r.url === OIDC && r.method === 'POST')
      .flush({ id: 14, clientId: 'wf_client_y', clientSecret: 's' }, acting('default'));

    expect(c.oidcClientsFor(b)).toEqual([]);
    expect(window.alert).not.toHaveBeenCalled();
    expect(c.issuedCredentials()).toBeNull();
    expect(snack.open).toHaveBeenCalledWith(expect.stringContaining("ran in tenant 'default'"), expect.anything(), expect.anything());
  });

  /**
   * The form is a draft, not a record. A refused create used to leave nine
   * fields and three toggles filled in with no way to empty them but by hand
   * or a page reload, which is how an operator ends up editing a form they
   * meant to abandon.
   */
  function fillTheForm(c: Exposed) {
    c.newOidcClient = { name: 'Augur dev' };
    c.newOidcClientId = 'augur-dev';
    c.newOidcRedirects = 'https://augur.test/cb';
    c.newOidcWebOrigins = 'https://augur.test';
    c.newOidcPostLogout = 'https://augur.test/bye';
    c.newOidcScopes = 'openid augur.read';
    c.newOidcGrants = 'authorization_code refresh_token';
    c.newOidcMaxAge = 300;
    c.newOidcRefreshTtl = 86400;
    c.newOidcPublic = true;
    c.newOidcRequirePkce = false;
    c.newOidcRequireMfa = true;
  }

  /** Every field the form has, as a plain object, for comparing two states. */
  const formState = (c: Exposed) => ({
    name: c.newOidcClient.name,
    clientId: c.newOidcClientId,
    redirects: c.newOidcRedirects,
    webOrigins: c.newOidcWebOrigins,
    postLogout: c.newOidcPostLogout,
    scopes: c.newOidcScopes,
    grants: c.newOidcGrants,
    maxAge: c.newOidcMaxAge,
    refreshTtl: c.newOidcRefreshTtl,
    publicClient: c.newOidcPublic,
    requirePkce: c.newOidcRequirePkce,
    requireMfa: c.newOidcRequireMfa,
  });

  it('Clear puts the new-client form back to its first-load state', () => {
    const c = create();
    const pristine = formState(c);

    fillTheForm(c);
    expect(formState(c)).not.toEqual(pristine);

    c.resetNewOidcClient();

    // Back to first load, which is not the same as empty: scopes, grant types
    // and Require PKCE carry defaults an operator should not have to retype.
    expect(formState(c)).toEqual(pristine);
    expect(c.newOidcScopes).toBe('openid profile email');
    expect(c.newOidcGrants).toBe('authorization_code');
    expect(c.newOidcRequirePkce).toBe(true);
  });

  it('Clear talks to nobody', () => {
    const c = create();
    fillTheForm(c);

    c.resetNewOidcClient();

    // afterEach's ctl.verify() would catch a stray request, but saying it here
    // is the point of the button: it abandons a draft, it does not undo a
    // create.
    ctl.expectNone(() => true);
  });

  it('a refused create leaves the form alone, and Clear is what empties it', () => {
    const c = create();
    const b = row(c, 'cwvermaak-tech');
    expand(c, b);
    fillTheForm(c);
    const typed = formState(c);

    c.createOidcClient(b);
    ctl.expectOne(r => r.url === OIDC && r.method === 'POST')
      .flush({ error: 'clientId already in use for this tenant' },
             { status: 400, statusText: 'Bad Request' });

    // Keeping the values after a refusal is correct -- the operator usually
    // wants to fix one field. The defect was that there was no way out.
    expect(formState(c)).toEqual(typed);

    c.resetNewOidcClient();
    expect(c.newOidcClientId).toBe('');
    expect(c.newOidcScopes).toBe('openid profile email');
  });

  it('a successful create leaves the form exactly as Clear would', () => {
    const c = create();
    const b = row(c, 'cwvermaak-tech');
    expand(c, b);
    const pristine = formState(c);
    fillTheForm(c);
    c.newOidcPublic = false;

    c.createOidcClient(b);
    ctl.expectOne(r => r.url === OIDC && r.method === 'POST')
      .flush({ id: 20, clientId: 'augur-dev', clientSecret: 's' }, acting('cwvermaak-tech'));

    // The reset after a create was written out inline and had drifted: scopes,
    // grant types and Require PKCE stayed at whatever the last attempt used,
    // so the next client silently inherited them. One method, two callers.
    expect(formState(c)).toEqual(pristine);
  });

  it('Clear empties the SAML SP form too, including a pasted certificate', () => {
    const c = create();
    c.samlIdpDraft.entityId = 'https://sp.augur.test/metadata';
    c.samlIdpDraft.acsUrl = 'https://sp.augur.test/acs';
    c.samlIdpDraft.spCertificate = '-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----';

    c.resetSamlIdpDraft();

    expect(c.samlIdpDraft.entityId).toBe('');
    expect(c.samlIdpDraft.acsUrl).toBe('');
    expect(c.samlIdpDraft.spCertificate).toBe('');
    // The one default on this form that is not blank.
    expect(c.samlIdpDraft.enabled).toBe(true);
  });

  it("rotates and deletes in the row's tenant", () => {
    const c = create();
    const b = row(c, 'cwvermaak-tech');
    expand(c, b, [{ id: 11, clientId: 'keycrypt' }]);

    c.rotateOidcSecret(b, { id: 11, clientId: 'keycrypt' });
    const rotate = ctl.expectOne(`${OIDC}/11/rotate-secret`);
    expect(rotate.request.headers.get('X-WF-Tenant')).toBe('cwvermaak-tech');
    rotate.flush({ id: 11, clientId: 'keycrypt', clientSecret: 'new' }, acting('cwvermaak-tech'));
    expect(c.issuedFor(b)!.secret).toBe('new');
    expect(c.issuedFor(b)!.note).toContain('previous secret stopped working');
    c.dismissIssued();
    expect(c.issuedCredentials()).toBeNull();

    c.removeOidcClient(b, { id: 11, clientId: 'keycrypt' });
    const del = ctl.expectOne(`${OIDC}/11`);
    expect(del.request.method).toBe('DELETE');
    expect(del.request.headers.get('X-WF-Tenant')).toBe('cwvermaak-tech');
    del.flush(null, acting('cwvermaak-tech'));

    expect(c.oidcClientsFor(b)).toEqual([]);
  });

  it('renders the secret in the page, masked until asked for', () => {
    const c = create();
    const b = row(c, 'cwvermaak-tech');
    expand(c, b);
    c.newOidcRedirects = 'https://x.example/cb';
    c.createOidcClient(b);
    ctl.expectOne(r => r.url === OIDC && r.method === 'POST')
      .flush({ id: 20, clientId: 'keycrypt', clientSecret: 'wfs_top_secret_value' }, acting('cwvermaak-tech'));
    fixture.detectChanges();

    const panel = fixture.nativeElement.querySelector('.wf-secret-panel') as HTMLElement;
    expect(panel).not.toBeNull();
    expect(panel.textContent).toContain('keycrypt');
    // Masked by default -- the value is present in the DOM only once revealed.
    expect(panel.textContent).not.toContain('wfs_top_secret_value');
    expect(panel.textContent).toContain('•');

    c.secretVisible.set(true);
    fixture.detectChanges();
    expect((fixture.nativeElement.querySelector('.wf-secret-panel') as HTMLElement).textContent)
      .toContain('wfs_top_secret_value');

    c.dismissIssued();
    fixture.detectChanges();
    expect(fixture.nativeElement.querySelector('.wf-secret-panel')).toBeNull();
  });

  it("registers a SAML SP in the row's tenant", () => {
    const c = create();
    const b = row(c, 'cwvermaak-tech');
    expand(c, b);
    c.samlIdpDraft.entityId = 'urn:keycrypt';
    c.samlIdpDraft.acsUrl = 'https://keycrypt.example/acs';

    c.createSamlIdpSp(b);

    const req = ctl.expectOne(r => r.url === SPS && r.method === 'POST');
    expect(req.request.headers.get('X-WF-Tenant')).toBe('cwvermaak-tech');
    req.flush({ id: 4, entityId: 'urn:keycrypt', acsUrl: 'https://keycrypt.example/acs' }, acting('cwvermaak-tech'));
    expect(c.samlSpsFor(b).map(x => x.entityId)).toEqual(['urn:keycrypt']);
  });

  // ---- webOrigins: present on every create, in every tenant -------------
  //
  // PR #126 made webOrigins mandatory server-side for a public client with a
  // browser redirect URI, and the form had no field for it -- so the portal
  // could not register a browser client in ANY tenant. These pin both halves:
  // the field is always sent, and the behaviour is not specific to whichever
  // tenant happened to be reported.

  it('sends webOrigins on every create, present but empty when nothing applies', () => {
    const c = create();
    const a = row(c, 'default');
    expand(c, a);
    c.newOidcRedirects = 'https://app.example/cb';   // confidential: no origin needed

    c.createOidcClient(a);

    const req = ctl.expectOne(r => r.url === OIDC && r.method === 'POST');
    // Present, not absent. An omitted key and an empty list are different
    // things to the server, and only one of them is a deliberate "none".
    expect(Object.prototype.hasOwnProperty.call(req.request.body, 'webOrigins')).toBe(true);
    expect(req.request.body.webOrigins).toEqual([]);
    expect(Object.prototype.hasOwnProperty.call(req.request.body, 'postLogoutRedirectUris')).toBe(true);
    expect(req.request.body.postLogoutRedirectUris).toEqual([]);
    req.flush({ id: 20, clientId: 'wf_client_a', clientSecret: 's' }, acting('default'));
  });

  it.each(['default', 'cwvermaak-tech'])(
      'derives the web origin for a public browser client in tenant %s', slug => {
    const c = create();
    const t = row(c, slug);
    expand(c, t);
    c.newOidcPublic = true;
    c.newOidcRedirects = 'https://clepsydra.cwvermaak.tech/callback';
    c.newOidcWebOrigins = '';                        // left blank on purpose

    c.createOidcClient(t);

    const req = ctl.expectOne(r => r.url === OIDC && r.method === 'POST');
    expect(req.request.headers.get('X-WF-Tenant')).toBe(slug);
    expect(req.request.body.webOrigins).toEqual(['https://clepsydra.cwvermaak.tech']);
    req.flush({ id: 21, clientId: 'clepsydra-web', publicClient: true }, acting(slug));
  });

  it('an explicit web origin is never overwritten by the derived one', () => {
    const c = create();
    const a = row(c, 'default');
    expand(c, a);
    c.newOidcPublic = true;
    c.newOidcRedirects = 'https://app.example/cb';
    c.newOidcWebOrigins = 'https://cdn.example';     // app served elsewhere

    c.createOidcClient(a);

    const req = ctl.expectOne(r => r.url === OIDC && r.method === 'POST');
    expect(req.request.body.webOrigins).toEqual(['https://cdn.example']);
    req.flush({ id: 22, clientId: 'wf_client_b', publicClient: true }, acting('default'));
  });

  it('a native public client sends webOrigins empty, not derived', () => {
    const c = create();
    const a = row(c, 'default');
    expand(c, a);
    c.newOidcPublic = true;
    c.newOidcRedirects = 'http://127.0.0.1/callback tech.cwvermaak.clepsydra:/oauth2redirect';

    c.createOidcClient(a);

    const req = ctl.expectOne(r => r.url === OIDC && r.method === 'POST');
    expect(req.request.body.webOrigins).toEqual([]);
    req.flush({ id: 23, clientId: 'clepsydra-app', publicClient: true }, acting('default'));
  });

  // ---- editing in place -------------------------------------------------

  it.each(['default', 'cwvermaak-tech'])(
      'updates a client in place in tenant %s, sending webOrigins', slug => {
    const c = create();
    const t = row(c, slug);
    expand(c, t, [{ id: 31, clientId: 'some-web', publicClient: true,
                    redirectUris: ['https://some.example/callback'],
                    webOrigins: ['https://some.example'] }]);

    c.startEditOidc(c.oidcClientsFor(t)[0]);
    c.editOidc.postLogout = 'https://some.example/callback';
    c.saveEditOidc(t, c.oidcClientsFor(t)[0] as { id: number; clientId: string; publicClient: boolean });

    const req = ctl.expectOne(r => r.url === `${OIDC}/31` && r.method === 'PUT');
    expect(req.request.headers.get('X-WF-Tenant')).toBe(slug);
    expect(Object.prototype.hasOwnProperty.call(req.request.body, 'webOrigins')).toBe(true);
    expect(req.request.body.webOrigins).toEqual(['https://some.example']);
    expect(req.request.body.postLogoutRedirectUris).toEqual(['https://some.example/callback']);
    // Never sent: each would invalidate tokens already issued.
    expect(req.request.body.clientId).toBeUndefined();
    expect(req.request.body.clientSecret).toBeUndefined();
    expect(req.request.body.publicClient).toBeUndefined();
    req.flush({ id: 31, clientId: 'some-web', publicClient: true,
                redirectUris: ['https://some.example/callback'],
                webOrigins: ['https://some.example'],
                postLogoutRedirectUris: ['https://some.example/callback'] }, acting(slug));

    expect(c.editOidcId).toBeNull();
  });

  it('refuses to clear a browser client\'s origins, without a round trip', () => {
    const c = create();
    const a = row(c, 'default');
    expand(c, a, [{ id: 32, clientId: 'spa', publicClient: true,
                    redirectUris: ['https://spa.example/cb'],
                    webOrigins: ['https://spa.example'] }]);

    c.startEditOidc(c.oidcClientsFor(a)[0]);
    c.editOidc.webOrigins = '';                      // the change that breaks sign-in
    c.saveEditOidc(a, c.oidcClientsFor(a)[0] as { id: number; clientId: string; publicClient: boolean });

    ctl.expectNone(r => r.method === 'PUT');
    expect(snack.open).toHaveBeenCalledWith(
        expect.stringContaining('https://spa.example'), expect.anything(), expect.anything());
  });

  // ---- session / contact / claims ---------------------------------------
  //
  // Every field in this section is settable through /api/admin/tenants and
  // had no control at all, which is the same class of gap that left
  // keycrypt-web with no webOrigins: the API accepts it, the screen cannot
  // express it, so nobody knows it exists.

  it('refuses custom claims that are not a JSON object', () => {
    const c = create();
    const t = row(c, 'default') as Row & { sessionDraft: Record<string, unknown> };
    t.sessionDraft['customClaims'] = 'not json';
    expect(c.customClaimsError(t)).toContain('valid JSON');

    // An array parses but is not a claims object.
    t.sessionDraft['customClaims'] = '[1,2]';
    expect(c.customClaimsError(t)).toContain('JSON object');

    t.sessionDraft['customClaims'] = '{"org":"Acme"}';
    expect(c.customClaimsError(t)).toBeNull();

    t.sessionDraft['customClaims'] = '';
    expect(c.customClaimsError(t)).toBeNull();
  });

  it('sends ttls as numbers, a blank as null, and claims as an object', () => {
    const c = create();
    const t = row(c, 'default') as Row & { sessionDraft: Record<string, unknown> };
    t.sessionDraft['accessTtlMs'] = '300000';   // ngModel on a number input
    t.sessionDraft['refreshTtlMs'] = '';        // cleared = inherit
    t.sessionDraft['contactEmail'] = ' owner@example.com ';
    t.sessionDraft['customClaims'] = '{"org":"Acme"}';

    c.saveSessionSettings(t);

    const patch = tenantApi.update.mock.calls[0][1];
    // A number, not the input's string: the server stores ms as a number and
    // "300000" would be rejected or coerced unpredictably.
    expect(patch.accessTtlMs).toBe(300000);
    // Blank means inherit, and null is how that is said on the wire.
    expect(patch.refreshTtlMs).toBeNull();
    expect(patch.contactEmail).toBe('owner@example.com');
    expect(patch.customClaims).toEqual({ org: 'Acme' });
  });

  it('does not send anything when the claims JSON is unusable', () => {
    const c = create();
    const t = row(c, 'default') as Row & { sessionDraft: Record<string, unknown> };
    t.sessionDraft['customClaims'] = '{oops';

    c.saveSessionSettings(t);

    expect(tenantApi.update).not.toHaveBeenCalled();
  });

  it('states a duration in units a person uses', () => {
    const c = create();
    expect(c.humanMs(null)).toContain('inherits');
    expect(c.humanMs(60000)).toContain('60 seconds');
    expect(c.humanMs(300000)).toContain('5 minutes');
    expect(c.humanMs(604800000)).toContain('7.0 days');
  });

  // ---- refresh TTL at registration --------------------------------------
  //
  // The field existed on the DTO and in the update path, but create() never
  // persisted it: a caller sending it at registration got a 200 and a client
  // that inherited the default anyway.

  it('sends the refresh TTL when registering, as a number', () => {
    const c = create();
    const b = row(c, 'cwvermaak-tech');
    expand(c, b);
    c.newOidcRedirects = 'https://app.example/cb';
    (c as unknown as Record<string, unknown>)['newOidcRefreshTtl'] = '1209600';

    c.createOidcClient(b);

    const req = ctl.expectOne(r => r.url === OIDC && r.method === 'POST');
    expect(req.request.body.refreshTokenTtlSeconds).toBe(1209600);
    req.flush({ id: 40, clientId: 'x' }, acting('cwvermaak-tech'));
  });

  it('omits the TTL entirely when blank, so the server inherits', () => {
    const c = create();
    const b = row(c, 'default');
    expand(c, b);
    c.newOidcRedirects = 'https://app.example/cb';
    c.newOidcRefreshTtl = null;

    c.createOidcClient(b);

    const req = ctl.expectOne(r => r.url === OIDC && r.method === 'POST');
    // Absent, not null: on create the server treats absent as inherit and
    // refuses a non-positive value, so sending null would be a 400.
    expect(Object.prototype.hasOwnProperty.call(
        req.request.body, 'refreshTokenTtlSeconds')).toBe(false);
    req.flush({ id: 41, clientId: 'y' }, acting('default'));
  });

  it('states the TTL in units a person uses', () => {
    const c = create();
    c.newOidcRefreshTtl = 1209600;
    expect(c.refreshTtlHint()).toContain('14 days');   // not "14.0 days"
    c.newOidcRefreshTtl = 3600;
    expect(c.refreshTtlHint()).toContain('1 hour');
    c.newOidcRefreshTtl = 129600;                      // 1.5 days
    expect(c.refreshTtlHint()).toContain('1.5 days');
    c.newOidcRefreshTtl = 0;
    expect(c.refreshTtlHint()).toContain('positive');
  });

  it('says nothing under a blank TTL, because the explanation is in the popout', () => {
    const c = create();
    c.newOidcRefreshTtl = null;
    expect(c.refreshTtlHint()).toBe('');
    expect(c.refreshTtlInfo).toContain('inherits');
  });

  it('answers whether a web origin is needed from the client type and the redirects', () => {
    const c = create();

    c.newOidcPublic = false;
    c.newOidcRedirects = 'https://app.acme.test/callback';
    expect(c.webOriginInfo()).toContain('confidential');

    c.newOidcPublic = true;
    c.newOidcRedirects = 'http://127.0.0.1:1410/callback';
    expect(c.webOriginInfo()).toContain('loopback');

    c.newOidcRedirects = 'https://app.acme.test/callback';
    expect(c.webOriginInfo()).toContain('Required');
  });

  it('keeps the origin it is about to fill in inline, where it will be read', () => {
    // This one names a value the user did not type. Hiding it behind a hover
    // would mean meeting it for the first time on the created client.
    const c = create();
    c.newOidcPublic = true;
    c.newOidcRedirects = 'https://app.acme.test/callback';
    c.newOidcWebOrigins = '';
    expect(c.webOriginNote()).toContain('https://app.acme.test');

    c.newOidcWebOrigins = 'https://other.acme.test';
    expect(c.webOriginNote()).toBe('');

    c.newOidcPublic = false;
    c.newOidcWebOrigins = '';
    expect(c.webOriginNote()).toBe('');
  });
});
