package tech.cwvermaak.weldforge.service;

import jakarta.persistence.EntityNotFoundException;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tech.cwvermaak.weldforge.config.tenant.PublicHostProperties;
import tech.cwvermaak.weldforge.config.tenant.TenantAccessor;
import tech.cwvermaak.weldforge.model.SocialProviderType;
import tech.cwvermaak.weldforge.model.Tenant;
import tech.cwvermaak.weldforge.model.TenantSocialProvider;
import tech.cwvermaak.weldforge.model.User;
import tech.cwvermaak.weldforge.model.dto.SocialProviderDto;
import tech.cwvermaak.weldforge.model.dto.PasswordPolicyDto;
import tech.cwvermaak.weldforge.model.dto.TenantBrandingDto;
import tech.cwvermaak.weldforge.model.dto.TenantDto;
import tech.cwvermaak.weldforge.model.TenantSlugHoldback;
import tech.cwvermaak.weldforge.repository.RefreshTokenRepository;
import tech.cwvermaak.weldforge.repository.TenantRepository;
import tech.cwvermaak.weldforge.repository.TenantSlugHoldbackRepository;
import tech.cwvermaak.weldforge.repository.TenantSocialProviderRepository;
import tech.cwvermaak.weldforge.repository.UserRepository;

import java.time.LocalDateTime;
import tech.cwvermaak.weldforge.service.audit.AuditEventTypes;
import tech.cwvermaak.weldforge.service.audit.AuditService;
import tech.cwvermaak.weldforge.service.provider.ProviderVerifier;
import tech.cwvermaak.weldforge.service.security.PasswordPolicyOverrideValidator;
import tech.cwvermaak.weldforge.service.security.PasswordPolicyService;

import java.util.List;

/**
 * Tenant management with strict isolation:
 *
 * <ul>
 *   <li>A super admin sees and can manage every tenant (this is the only way
 *       to bring new tenants into existence).</li>
 *   <li>A regular tenant admin can only see, update, and configure social
 *       providers on <em>their own</em> tenant. Every other tenant is
 *       invisible to them — listing returns just their own row, looking up
 *       another tenant by id throws 403.</li>
 *   <li>No caller, super admin or otherwise, can mutate another tenant's
 *       social-provider config through a regular-admin session: the
 *       tenant id in the URL is always cross-checked against
 *       {@link TenantAccessor#requireSameTenant(Long)}.</li>
 * </ul>
 */
@Service
@RequiredArgsConstructor
public class TenantService {

    // Slug format / reserved-label / holdback validation lives in the shared
    // TenantSlugValidator (B-PROV-1) so the funnel enforces the same rules.

    private final TenantAccessor tenantAccessor;
    private final TenantRepository tenantRepository;
    private final TenantSocialProviderRepository providerRepository;
    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final TenantSlugHoldbackRepository slugHoldbackRepository;
    private final AuditService auditService;
    private final PublicHostProperties publicHost;
    private final TenantSlugValidator slugValidator;
    private final SlugWatchwordPolicy slugWatchwordPolicy;
    private final PasswordPolicyOverrideValidator passwordPolicyOverrideValidator;
    private final PasswordPolicyService passwordPolicyService;
    /** Last on purpose: appended so existing constructor call sites stay positionally valid. */
    private final tech.cwvermaak.weldforge.repository.OidcClientRepository oidcClientRepository;
    /** Appended after the note above for the same reason (WF-38). */
    private final tech.cwvermaak.weldforge.service.provider.ProviderVerifier providerVerifier;

    // ---- Tenant CRUD --------------------------------------------------

    public List<TenantDto> listTenants() {
        // PRD ADM-02: any admin role (READ_ONLY, TENANT_ADMIN, SUPER_ADMIN)
        // may list tenants. READ_ONLY and TENANT_ADMIN only see their own;
        // SUPER_ADMIN sees every tenant in the system.
        tenantAccessor.requireAnyAdmin();
        if (tenantAccessor.isSuperAdmin()) {
            return tenantRepository.findAll().stream().map(TenantService::toDto).toList();
        }
        return List.of(toDto(tenantAccessor.requireTenant()));
    }

    public TenantDto getTenant(Long id) {
        tenantAccessor.requireAnyAdmin();
        Tenant t = tenantRepository.findById(id)
                .orElseThrow(() -> new EntityNotFoundException("Tenant " + id + " not found"));
        tenantAccessor.requireSameTenant(t.getId());
        return toDto(t);
    }

    @Transactional
    public TenantDto createTenant(TenantDto dto) {
        // New tenants can only be minted by a super admin — otherwise a
        // regular admin could spin up a tenant and trivially see everyone
        // else's data via that tenant's APIs.
        tenantAccessor.requireSuperAdmin();

        String slug = requireSlug(dto.getSlug());
        if (tenantRepository.existsBySlug(slug)) {
            throw new IllegalArgumentException("Tenant slug already in use: " + slug);
        }
        Tenant t = Tenant.builder()
                .slug(slug)
                .name(dto.getName() != null ? dto.getName() : slug)
                .displayName(dto.getDisplayName())
                .enabled(dto.getEnabled() == null ? true : dto.getEnabled())
                .accessTtlMs(validateTtl(dto.getAccessTtlMs(), "accessTtlMs"))
                .refreshTtlMs(validateTtl(dto.getRefreshTtlMs(), "refreshTtlMs"))
                .customClaims(dto.getCustomClaims())
                // New tenants are UNVERIFIED by default. A super-admin
                // marks them verified via the explicit verify endpoint.
                // contactEmail is stored at create time so V2 of
                // identity-proofing has a verification target.
                .contactEmail(dto.getContactEmail())
                .build();
        Tenant saved = tenantRepository.save(t);
        // V2c: a brand-sensitive slug (bank, pay, secure, …) is flagged for
        // super-admin review rather than trusted on sight.
        slugWatchwordPolicy.flagIfWatchword(saved);
        auditService.recordAdmin(AuditEventTypes.TENANT_CREATE, currentActor(),
                AuditEventTypes.TARGET_TENANT, String.valueOf(saved.getId()),
                AuditService.meta("slug", saved.getSlug(), "name", saved.getName()));
        return toDto(saved);
    }

    @Transactional
    public TenantDto updateTenant(Long id, TenantDto dto) {
        tenantAccessor.requireTenantAdmin();
        Tenant t = tenantRepository.findById(id)
                .orElseThrow(() -> new EntityNotFoundException("Tenant " + id + " not found"));
        tenantAccessor.requireSameTenant(t.getId());

        if (dto.getName() != null) t.setName(dto.getName());
        if (dto.getDisplayName() != null) t.setDisplayName(dto.getDisplayName());
        // Only a super admin may enable/disable a tenant.
        if (dto.getEnabled() != null) {
            if (!tenantAccessor.isSuperAdmin() && !dto.getEnabled().equals(t.getEnabled())) {
                throw new AccessDeniedException("Only a super admin can toggle tenant enable state");
            }
            t.setEnabled(dto.getEnabled());
        }
        if (dto.getAccessTtlMs() != null)  t.setAccessTtlMs(validateTtl(dto.getAccessTtlMs(), "accessTtlMs"));
        if (dto.getRefreshTtlMs() != null) t.setRefreshTtlMs(validateTtl(dto.getRefreshTtlMs(), "refreshTtlMs"));
        if (dto.getCustomClaims() != null) t.setCustomClaims(dto.getCustomClaims());
        if (dto.getRegistrationEnabled() != null)        t.setRegistrationEnabled(dto.getRegistrationEnabled());
        if (dto.getPasswordRecoveryEnabled() != null)    t.setPasswordRecoveryEnabled(dto.getPasswordRecoveryEnabled());
        if (dto.getEmailVerificationRequired() != null)  t.setEmailVerificationRequired(dto.getEmailVerificationRequired());
        if (dto.getReturnToCallerEnabled() != null)      t.setReturnToCallerEnabled(dto.getReturnToCallerEnabled());
        if (dto.getSamlWantAuthnRequestsSigned() != null) t.setSamlWantAuthnRequestsSigned(dto.getSamlWantAuthnRequestsSigned());
        if (dto.getBranding() != null)                   t.setBranding(dto.getBranding());
        if (dto.getPasswordPolicy() != null) {
            // Validated at write time so a bad value is a 400 the administrator
            // reads now, rather than a registration failure their users hit
            // later. The login path never throws on this column.
            passwordPolicyOverrideValidator.validate(dto.getPasswordPolicy());
            // An empty object is how the UI says "stop overriding" — stored as
            // NULL so it reads as inherit rather than as an override of nothing.
            t.setPasswordPolicy(dto.getPasswordPolicy().isEmpty() ? null : dto.getPasswordPolicy());
        }
        // contactEmail can be updated freely; it is NOT a privileged field.
        // verifiedAt is deliberately NOT settable here — the explicit
        // verify/unverify endpoints are the only way to flip it, so a
        // regular tenant admin can't self-promote to verified by PUTting
        // their own tenant record. See docs/auth-url-spec.md.
        if (dto.getContactEmail() != null)               t.setContactEmail(dto.getContactEmail());
        // Blank is a real value: it clears the restriction. Treating it as
        // "unchanged" would make an allow-list impossible to remove.
        if (dto.getAllowedEmailDomains() != null) {
            String cleaned = String.join(" ",
                    tech.cwvermaak.weldforge.service.EmailDomainPolicy.parse(dto.getAllowedEmailDomains()));
            t.setAllowedEmailDomains(cleaned.isBlank() ? null : cleaned);
        }
        // slug is immutable — changing it would break OAuth2 registration IDs.
        auditService.recordAdmin(AuditEventTypes.TENANT_UPDATE, currentActor(),
                AuditEventTypes.TARGET_TENANT, String.valueOf(t.getId()),
                AuditService.meta("slug", t.getSlug()));
        return toDto(t);
    }

    @Transactional
    public void deleteTenant(Long id) {
        // Hard-destructive: super admin only.
        tenantAccessor.requireSuperAdmin();
        Tenant t = tenantRepository.findById(id)
                .orElseThrow(() -> new EntityNotFoundException("Tenant " + id + " not found"));

        // Kill every active session for the tenant BEFORE the row goes away.
        // Bumping token_version invalidates outstanding access JWTs at the
        // next JwtAuthenticationFilter check; revoking the refresh-token
        // families closes the refresh-side. Without this, a stolen
        // pre-deletion session would silently keep working as a stale
        // identity if the slug were ever reused.
        int versionsBumped = userRepository.bumpTokenVersionForTenant(id);
        int refreshRevoked = refreshTokenRepository.revokeAllForTenant(
                id, LocalDateTime.now(), "tenant_deleted");

        // Record the release so {@code requireSlug} can refuse the slug
        // during the holdback window. The actor user-id is left null when
        // an audit context isn't pinned to a user (machine-driven deletes).
        User actor = currentActor();
        slugHoldbackRepository.save(TenantSlugHoldback.builder()
                .slug(t.getSlug())
                .releasedAt(LocalDateTime.now())
                .releasedReason("tenant_deleted")
                .releasedByUserId(actor != null ? actor.getId() : null)
                .build());

        tenantRepository.delete(t);
        auditService.recordAdmin(AuditEventTypes.TENANT_DELETE, actor,
                AuditEventTypes.TARGET_TENANT, String.valueOf(id),
                AuditService.meta("slug", t.getSlug(),
                        "users_invalidated", versionsBumped,
                        "refresh_tokens_revoked", refreshRevoked,
                        "holdback_days", publicHost.getSlugHoldbackDays()));
    }

    /**
     * Mark a tenant as identity-proofed. SUPER_ADMIN only — this is a
     * trust-level signal surfaced on every public branding response, so
     * a regular tenant admin must not be able to self-promote. Idempotent:
     * verifying an already-verified tenant is a no-op except for an
     * audit-trail entry recording the re-verification.
     *
     * <p>See {@code docs/auth-url-spec.md} §"Tenant identity-proofing".</p>
     */
    @Transactional
    public TenantDto verifyTenant(Long id) {
        tenantAccessor.requireSuperAdmin();
        Tenant t = tenantRepository.findById(id)
                .orElseThrow(() -> new EntityNotFoundException("Tenant " + id + " not found"));

        User actor = currentActor();
        boolean wasVerified = t.getVerifiedAt() != null;
        t.setVerifiedAt(LocalDateTime.now());
        t.setVerifiedByUserId(actor != null ? actor.getId() : null);
        Tenant saved = tenantRepository.save(t);

        auditService.recordAdmin(AuditEventTypes.TENANT_VERIFIED, actor,
                AuditEventTypes.TARGET_TENANT, String.valueOf(saved.getId()),
                AuditService.meta("slug", saved.getSlug(),
                        "re_verification", wasVerified));
        return toDto(saved);
    }

    /**
     * Revoke a tenant's identity-proofed status. SUPER_ADMIN only.
     * Useful when the platform later learns a verified tenant was
     * misrepresenting its identity. Idempotent.
     */
    @Transactional
    public TenantDto unverifyTenant(Long id) {
        tenantAccessor.requireSuperAdmin();
        Tenant t = tenantRepository.findById(id)
                .orElseThrow(() -> new EntityNotFoundException("Tenant " + id + " not found"));

        User actor = currentActor();
        LocalDateTime previousVerifiedAt = t.getVerifiedAt();
        Long previousVerifier = t.getVerifiedByUserId();
        t.setVerifiedAt(null);
        t.setVerifiedByUserId(null);
        Tenant saved = tenantRepository.save(t);

        auditService.recordAdmin(AuditEventTypes.TENANT_UNVERIFIED, actor,
                AuditEventTypes.TARGET_TENANT, String.valueOf(saved.getId()),
                AuditService.meta("slug", saved.getSlug(),
                        "previously_verified_at",
                            previousVerifiedAt == null ? "never" : previousVerifiedAt.toString(),
                        "previously_verified_by_user_id",
                            previousVerifier == null ? "none" : previousVerifier.toString()));
        return toDto(saved);
    }

    // ---- Social provider CRUD ----------------------------------------

    public List<SocialProviderDto> listProviders(Long tenantId) {
        tenantAccessor.requireAnyAdmin();
        Tenant t = tenantRepository.findById(tenantId)
                .orElseThrow(() -> new EntityNotFoundException("Tenant " + tenantId + " not found"));
        tenantAccessor.requireSameTenant(t.getId());
        return providerRepository.findByTenantId(tenantId).stream()
                .map(p -> toDto(p, t.getSlug()))
                .toList();
    }

    @Transactional
    public SocialProviderDto upsertProvider(Long tenantId, SocialProviderDto dto) {
        tenantAccessor.requireTenantAdmin();
        if (dto.getProvider() == null) {
            throw new IllegalArgumentException("provider is required");
        }
        if (dto.getClientId() == null || dto.getClientId().isBlank()) {
            throw new IllegalArgumentException("clientId is required");
        }
        Tenant tenant = tenantRepository.findById(tenantId)
                .orElseThrow(() -> new EntityNotFoundException("Tenant " + tenantId + " not found"));
        tenantAccessor.requireSameTenant(tenant.getId());

        TenantSocialProvider existing = providerRepository
                .findByTenantIdAndProvider(tenantId, dto.getProvider())
                .orElse(null);

        // What this provider may ASSERT about an upstream's authentication,
        // validated on the MERGED result rather than on the payload.
        //
        // This is an upsert where an omitted field means "leave it alone", so
        // the payload on its own cannot be judged: a request setting
        // assertedAmr=hwk and omitting requiredHd would be refused even though
        // the row already carries the gate, and -- far worse -- a request
        // clearing requiredHd while omitting assertedAmr would pass validation
        // of the payload and leave a stored hwk assertion with nothing backing
        // it. Both are decided correctly only against the values that will
        // actually be in the row. See AssertedAmrPolicy for each rule.
        String mergedAmr = merged(dto.getAssertedAmr(),
                existing == null ? null : existing.getAssertedAmr());
        String mergedHd = merged(dto.getRequiredHd(),
                existing == null ? null : existing.getRequiredHd());
        tech.cwvermaak.weldforge.service.security.AssertedAmrPolicy.validate(mergedAmr, mergedHd);
        String mergedTids = merged(dto.getAllowedTids(),
                existing == null ? null : existing.getAllowedTids());
        mergedTids = tech.cwvermaak.weldforge.service.security.EntraDirectoryPolicy
                .normalise(dto.getProvider(), mergedTids);

        if (existing == null) {
            if (dto.getClientSecret() == null || dto.getClientSecret().isBlank()) {
                throw new IllegalArgumentException("clientSecret is required for a new provider");
            }
            // Verify-before-enable (WF-38): a brand-new provider cannot be created
            // already enabled — it has never been reached. Create it, run Test
            // connection, then enable. Existing rows are grandfathered (see below).
            if (Boolean.TRUE.equals(dto.getEnabled())) {
                throw new IllegalArgumentException(
                        "Test connection before enabling a new provider");
            }
            TenantSocialProvider fresh = TenantSocialProvider.builder()
                    .tenant(tenant)
                    .provider(dto.getProvider())
                    .displayName(dto.getDisplayName())
                    .clientId(dto.getClientId())
                    .clientSecret(dto.getClientSecret())
                    .scopes(dto.getScopes())
                    .assertedAmr(mergedAmr)
                    .requiredHd(mergedHd)
                    .allowedTids(mergedTids)
                    // Starts disabled: verify-before-enable (WF-38). The explicit
                    // enabled=true case was refused above; null/false both land here.
                    .enabled(false)
                    .build();
            TenantSocialProvider saved = providerRepository.save(fresh);
            auditService.recordAdmin(AuditEventTypes.SOCIAL_PROVIDER_UPSERT, currentActor(),
                    AuditEventTypes.TARGET_SOCIAL_PROVIDER, String.valueOf(saved.getId()),
                    AuditService.meta("tenant", tenant.getSlug(), "provider", saved.getProvider().name(), "created", true));
            return toDto(saved, tenant.getSlug());
        }

        existing.setClientId(dto.getClientId());
        if (dto.getClientSecret() != null && !dto.getClientSecret().isBlank()) {
            existing.setClientSecret(dto.getClientSecret());
        }
        if (dto.getDisplayName() != null) existing.setDisplayName(dto.getDisplayName());
        if (dto.getScopes() != null) existing.setScopes(dto.getScopes());
        // Already merged and validated together above. A blank clears, rather
        // than being ignored like the other optional fields: withdrawing an
        // assertion has to be possible through the same form that made it, and
        // "send nothing to turn it off" is not a rule an administrator could
        // discover.
        existing.setAssertedAmr(mergedAmr);
        existing.setRequiredHd(mergedHd);
        existing.setAllowedTids(mergedTids);
        if (dto.getEnabled() != null) {
            // A broken provider cannot be (re-)enabled until a successful Test
            // connection clears it (WF-38). Existing never-broken rows are
            // grandfathered — this does not demand a verify of what already works.
            if (Boolean.TRUE.equals(dto.getEnabled()) && Boolean.TRUE.equals(existing.getBroken())) {
                throw new IllegalArgumentException(
                        "This provider is marked broken — run Test connection before enabling it");
            }
            existing.setEnabled(dto.getEnabled());
        }
        auditService.recordAdmin(AuditEventTypes.SOCIAL_PROVIDER_UPSERT, currentActor(),
                AuditEventTypes.TARGET_SOCIAL_PROVIDER, String.valueOf(existing.getId()),
                AuditService.meta("tenant", tenant.getSlug(), "provider", existing.getProvider().name(), "created", false));
        return toDto(existing, tenant.getSlug());
    }

    /**
     * Run Test connection (WF-38) for one social provider. A success clears the
     * broken flag and stamps {@code lastVerifiedAt}; a failure marks it broken
     * (so sign-in withholds it) and records why. Returns the updated provider so
     * the admin screen can show the outcome.
     */
    @Transactional
    public SocialProviderDto verifyProvider(Long tenantId, SocialProviderType provider) {
        tenantAccessor.requireTenantAdmin();
        if (provider == null) throw new IllegalArgumentException("provider is required");
        Tenant tenant = tenantRepository.findById(tenantId)
                .orElseThrow(() -> new EntityNotFoundException("Tenant " + tenantId + " not found"));
        tenantAccessor.requireSameTenant(tenant.getId());
        TenantSocialProvider row = providerRepository.findByTenantIdAndProvider(tenantId, provider)
                .orElseThrow(() -> new EntityNotFoundException(
                        "Provider " + provider + " not configured for tenant " + tenantId));

        ProviderVerifier.Outcome outcome = providerVerifier.verify(row);
        if (outcome.ok()) {
            row.setBroken(false);
            row.setLastVerifiedAt(LocalDateTime.now());
            row.setLastVerifyError(null);
        } else {
            row.setBroken(true);
            String err = outcome.error();
            row.setLastVerifyError(err == null ? "verification failed"
                    : err.substring(0, Math.min(err.length(), 512)));
        }
        auditService.recordAdmin(AuditEventTypes.SOCIAL_PROVIDER_VERIFY, currentActor(),
                AuditEventTypes.TARGET_SOCIAL_PROVIDER, String.valueOf(row.getId()),
                AuditService.meta("tenant", tenant.getSlug(), "provider", provider.name(),
                        "ok", String.valueOf(outcome.ok())));
        return toDto(row, tenant.getSlug());
    }

    /**
     * WF-47: a real end-user sign-in was refused by the upstream because the
     * tenant's configured client credentials are bad. Mark the provider broken
     * so {@link #listEnabledProvidersForSlug} stops offering it and the admin
     * sees the reason, exactly as the admin Test-connection would (WF-38) — but
     * driven by the live OAuth2 failure path, with no admin principal.
     *
     * <p>Called from {@code OAuth2LoginFailureHandler} and ONLY for upstream
     * credential error codes (never a user cancel or a domain-gate denial — the
     * handler discriminates). Idempotent and self-throttling: it acts only on
     * the not-broken → broken transition, so a storm of failed sign-ins records
     * one event, not one per attempt. A missing, disabled or already-broken
     * provider, or an unknown slug, is a quiet no-op — this never throws into
     * the sign-in failure path.
     */
    @Transactional
    public void markSocialProviderBrokenFromLogin(String slug, SocialProviderType provider, String errorCode) {
        if (slug == null || provider == null) return;
        TenantSocialProvider row = providerRepository
                .findByTenant_SlugAndProviderAndEnabledTrue(slug, provider)
                .orElse(null);
        if (row == null) return;                               // not configured / disabled
        if (Boolean.TRUE.equals(row.getBroken())) return;      // already broken — don't repeat

        row.setBroken(true);
        String reason = "Upstream rejected the configured client credentials during a user sign-in ("
                + errorCode + ")";
        row.setLastVerifyError(reason.substring(0, Math.min(reason.length(), 512)));

        auditService.recordAnonymous(AuditEventTypes.SOCIAL_PROVIDER_AUTO_BROKEN,
                tech.cwvermaak.weldforge.model.AuditEvent.Outcome.FAILURE,
                row.getTenant().getId(), null,
                AuditEventTypes.TARGET_SOCIAL_PROVIDER, String.valueOf(row.getId()),
                AuditService.meta("tenant", slug, "provider", provider.name(), "error_code", errorCode));
    }

    @Transactional
    public void deleteProvider(Long tenantId, SocialProviderType provider) {
        tenantAccessor.requireTenantAdmin();
        Tenant tenant = tenantRepository.findById(tenantId)
                .orElseThrow(() -> new EntityNotFoundException("Tenant " + tenantId + " not found"));
        tenantAccessor.requireSameTenant(tenant.getId());
        providerRepository.findByTenantIdAndProvider(tenantId, provider)
                .ifPresent(row -> {
                    providerRepository.delete(row);
                    auditService.recordAdmin(AuditEventTypes.SOCIAL_PROVIDER_DELETE, currentActor(),
                            AuditEventTypes.TARGET_SOCIAL_PROVIDER, String.valueOf(row.getId()),
                            AuditService.meta("tenant", tenant.getSlug(), "provider", provider.name()));
                });
    }

    private User currentActor() {
        String tenantSlug = tech.cwvermaak.weldforge.config.tenant.TenantContext.get();
        var auth = org.springframework.security.core.context.SecurityContextHolder.getContext().getAuthentication();
        if (tenantSlug == null || auth == null || !(auth.getPrincipal() instanceof String email)) return null;
        return userRepository.findByTenant_SlugAndEmailIgnoreCase(tenantSlug, email).orElse(null);
    }

    // ---- Public discovery --------------------------------------------

    /**
     * Enabled providers for a tenant — unauthenticated callers hit this to
     * discover which social login buttons to render. No secrets are returned.
     */
    /**
     * Public, unauthenticated branding lookup. Used by the Angular login SPA
     * to render a tenant-customised login screen. Returns no secrets.
     */
    /**
     * Public, unauthenticated password-policy lookup — the <em>effective</em>
     * rules for this tenant, so the register and reset forms can state them
     * before the user submits rather than only on rejection.
     *
     * <p>Returns the deployment baseline for a tenant with no override, which
     * is also what an unknown-but-valid slug would look like; the 404 for a
     * missing tenant matches the sibling branding endpoint rather than
     * inventing a different contract.
     */
    public PasswordPolicyDto getPasswordPolicyForSlug(String slug) {
        Tenant t = tenantRepository.findBySlug(slug)
                .orElseThrow(() -> new EntityNotFoundException("Tenant " + slug + " not found"));
        return PasswordPolicyDto.from(passwordPolicyService.effectivePolicyFor(t));
    }

    public TenantBrandingDto getBrandingForSlug(String slug) {
        Tenant t = tenantRepository.findBySlug(slug)
                .orElseThrow(() -> new EntityNotFoundException("Tenant " + slug + " not found"));
        return TenantBrandingDto.builder()
                .slug(t.getSlug())
                .displayName(t.getDisplayName() != null ? t.getDisplayName() : t.getName())
                .registrationEnabled(t.getRegistrationEnabled() == null ? Boolean.TRUE : t.getRegistrationEnabled())
                .passwordRecoveryEnabled(t.getPasswordRecoveryEnabled() == null ? Boolean.TRUE : t.getPasswordRecoveryEnabled())
                .verified(t.getVerifiedAt() != null)
                .branding(t.getBranding())
                .build();
    }

    /**
     * Branding for the login screen, for a specific OIDC client.
     *
     * <p>The client's keys overlay the tenant's; see {@link BrandingMerge}.
     *
     * <p>An UNKNOWN client id returns the tenant's branding rather than 404,
     * and that is deliberate. This endpoint is public and pre-authentication,
     * so a 404 would let anyone enumerate which client ids exist in a tenant
     * by watching the status code. Returning the tenant default leaks nothing
     * and degrades to exactly what the screen showed before.
     */
    public TenantBrandingDto getBrandingForSlug(String slug, String clientId) {
        TenantBrandingDto base = getBrandingForSlug(slug);
        if (clientId == null || clientId.isBlank()) return base;

        Tenant t = tenantRepository.findBySlug(slug).orElseThrow();
        return oidcClientRepository.findByTenantIdAndClientId(t.getId(), clientId)
                .map(c -> base.toBuilder()
                        .branding(BrandingMerge.merge(base.getBranding(), c.getBranding()))
                        .build())
                .orElse(base);
    }

    public List<SocialProviderDto> listEnabledProvidersForSlug(String slug) {
        Tenant t = tenantRepository.findBySlug(slug)
                .orElseThrow(() -> new EntityNotFoundException("Tenant " + slug + " not found"));
        return providerRepository.findByTenantIdAndEnabledTrueAndBrokenFalse(t.getId()).stream()
                .map(p -> {
                    SocialProviderDto d = toDto(p, t.getSlug());
                    d.setClientId(null);
                    d.setClientSecret(null);
                    // Internal operational state the login page has no business
                    // with: the secret hint, whether it is broken, when it was
                    // verified. This endpoint is public and unauthenticated.
                    d.setClientSecretHint(null);
                    d.setBroken(null);
                    d.setLastVerifiedAt(null);
                    // A login page has no business knowing what the server will
                    // assert about an upstream, nor which organisation is
                    // required to get in: the first is an internal trust
                    // decision and the second names a customer. This endpoint
                    // is public and unauthenticated -- it runs before anyone
                    // has proved anything.
                    d.setAssertedAmr(null);
                    d.setRequiredHd(null);
                    d.setAllowedTids(null);
                    return d;
                })
                .toList();
    }

    // ---- Mapping ------------------------------------------------------

    private static TenantDto toDto(Tenant t) {
        return TenantDto.builder()
                .id(t.getId())
                .slug(t.getSlug())
                .name(t.getName())
                .displayName(t.getDisplayName())
                .enabled(t.getEnabled())
                .accessTtlMs(t.getAccessTtlMs())
                .refreshTtlMs(t.getRefreshTtlMs())
                .customClaims(t.getCustomClaims())
                .registrationEnabled(t.getRegistrationEnabled())
                .passwordRecoveryEnabled(t.getPasswordRecoveryEnabled())
                .emailVerificationRequired(t.getEmailVerificationRequired())
                .returnToCallerEnabled(t.getReturnToCallerEnabled())
                .samlWantAuthnRequestsSigned(t.getSamlWantAuthnRequestsSigned())
                .branding(t.getBranding())
                .passwordPolicy(t.getPasswordPolicy())
                .contactEmail(t.getContactEmail())
                .allowedEmailDomains(t.getAllowedEmailDomains())
                .verifiedAt(t.getVerifiedAt())
                .verifiedByUserId(t.getVerifiedByUserId())
                .build();
    }

    /**
     * PRD SSO-03: enforce 1 minute - 30 days range on configurable session
     * lifetimes. Null passes through unchanged (caller will use defaults).
     */
    private static Long validateTtl(Long ms, String field) {
        if (ms == null) return null;
        long MIN = 60_000L;             // 1 minute
        long MAX = 30L * 24 * 3600 * 1000; // 30 days
        if (ms < MIN || ms > MAX) {
            throw new IllegalArgumentException(field + " must be between 60_000 and 2_592_000_000 ms");
        }
        return ms;
    }

    /**
     * Upsert semantics for one field: null in the payload means "leave it",
     * a blank means "clear it", anything else replaces.
     */
    private static String merged(String incoming, String current) {
        return incoming == null ? blankToNull(current) : blankToNull(incoming);
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s.trim();
    }

    private static SocialProviderDto toDto(TenantSocialProvider p, String tenantSlug) {
        return SocialProviderDto.builder()
                .id(p.getId())
                .tenantId(p.getTenant().getId())
                .provider(p.getProvider())
                .displayName(p.getDisplayName())
                .clientId(p.getClientId())
                .clientSecretHint(secretHint(p.getClientSecret()))
                .scopes(p.getScopes())
                .assertedAmr(p.getAssertedAmr())
                .requiredHd(p.getRequiredHd())
                .allowedTids(p.getAllowedTids())
                .enabled(p.getEnabled())
                .broken(p.getBroken())
                .lastVerifiedAt(p.getLastVerifiedAt())
                .registrationId(tenantSlug + "-" + p.getProvider().name().toLowerCase())
                .build();
    }

    /**
     * The last 4 characters of a saved secret, for the "saved, ending in …"
     * hint (WF-38). Never the whole value; null when there is no secret or it
     * is too short to hint without effectively revealing it.
     */
    private static String secretHint(String secret) {
        if (secret == null || secret.length() < 6) return null;
        return secret.substring(secret.length() - 4);
    }

    private String requireSlug(String slug) {
        // B-PROV-1: delegate to the shared validator so the admin path and the
        // self-service payment funnel enforce identical rules.
        return slugValidator.validate(slug);
    }
}
