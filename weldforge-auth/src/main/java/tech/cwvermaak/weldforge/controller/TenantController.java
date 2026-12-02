package tech.cwvermaak.weldforge.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import tech.cwvermaak.weldforge.model.SocialProviderType;
import tech.cwvermaak.weldforge.model.dto.SamlProviderDto;
import tech.cwvermaak.weldforge.model.dto.SocialProviderDto;
import tech.cwvermaak.weldforge.model.dto.TenantDto;
import tech.cwvermaak.weldforge.model.dto.CrmProviderDto;
import tech.cwvermaak.weldforge.model.dto.FederationRulesDto;
import tech.cwvermaak.weldforge.model.dto.LdapProviderDto;
import tech.cwvermaak.weldforge.model.dto.MfaPolicyDto;
import tech.cwvermaak.weldforge.model.dto.TwilioProviderDto;
import tech.cwvermaak.weldforge.service.TenantMfaPolicyService;
import tech.cwvermaak.weldforge.service.TenantSamlService;
import tech.cwvermaak.weldforge.service.TenantService;
import tech.cwvermaak.weldforge.service.TenantTwilioService;
import tech.cwvermaak.weldforge.service.crm.TenantCrmService;
import tech.cwvermaak.weldforge.service.federation.TenantFederationRulesService;
import tech.cwvermaak.weldforge.service.ldap.TenantLdapService;
import tech.cwvermaak.weldforge.service.saml.SamlMetadataParser;

import java.util.List;
import java.util.Map;

/**
 * Administration of tenants and their per-tenant social provider config.
 * All endpoints sit under /api/admin so they're behind the authenticated
 * admin chain.
 */
@RestController
@RequestMapping("/api/admin/tenants")
@RequiredArgsConstructor
public class TenantController {

    private final TenantService tenantService;
    private final tech.cwvermaak.weldforge.service.TenantVerificationService tenantVerificationService;
    private final TenantSamlService tenantSamlService;
    private final TenantTwilioService tenantTwilioService;
    private final TenantMfaPolicyService tenantMfaPolicyService;
    private final TenantFederationRulesService tenantFederationRulesService;
    private final TenantLdapService tenantLdapService;
    private final TenantCrmService tenantCrmService;
    private final SamlMetadataParser samlMetadataParser;
    private final tech.cwvermaak.weldforge.config.tenant.TenantAccessor tenantAccessor;
    private final tech.cwvermaak.weldforge.service.TenantSignInRuleService signInRuleService;

    @GetMapping
    public ResponseEntity<List<TenantDto>> list() {
        return ResponseEntity.ok(tenantService.listTenants());
    }

    @GetMapping("/{id}")
    public ResponseEntity<TenantDto> get(@PathVariable Long id) {
        return ResponseEntity.ok(tenantService.getTenant(id));
    }

    @PostMapping
    public ResponseEntity<TenantDto> create(@RequestBody TenantDto dto) {
        return ResponseEntity.ok(tenantService.createTenant(dto));
    }

    @PutMapping("/{id}")
    public ResponseEntity<TenantDto> update(@PathVariable Long id, @RequestBody TenantDto dto) {
        return ResponseEntity.ok(tenantService.updateTenant(id, dto));
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> delete(@PathVariable Long id) {
        tenantService.deleteTenant(id);
        return ResponseEntity.noContent().build();
    }

    // -- Identity proofing (SUPER_ADMIN only) -------------------------
    //
    // Flip the verified bit on a tenant. The public branding endpoint
    // exposes this as `verified: boolean` so the Angular auth-shell can
    // show an "Unverified tenant" warning before a user types
    // credentials. See docs/auth-url-spec.md §"Tenant identity-proofing".

    @PostMapping("/{id}/verify")
    public ResponseEntity<TenantDto> verify(@PathVariable Long id) {
        return ResponseEntity.ok(tenantService.verifyTenant(id));
    }

    @PostMapping("/{id}/unverify")
    public ResponseEntity<TenantDto> unverify(@PathVariable Long id) {
        return ResponseEntity.ok(tenantService.unverifyTenant(id));
    }

    /**
     * Issue an email-based verification challenge for the tenant.
     * TENANT_ADMIN of the target tenant (SUPER_ADMIN for any tenant).
     * The token is sent to the tenant's contact_email; whoever can
     * read that inbox completes the proof by clicking the link, at
     * which point `verified_at` is flipped. See
     * docs/auth-url-spec.md §"Tenant identity-proofing".
     */
    @PostMapping("/{id}/request-verification")
    public ResponseEntity<Map<String, Object>> requestVerification(@PathVariable Long id) {
        var outcome = tenantVerificationService.requestVerification(id);
        // V2b: the challenge may be sent, or declined by the domain gate and
        // queued for super-admin review. The caller needs to know which.
        return ResponseEntity.accepted().body(Map.of("outcome", outcome.name()));
    }

    /**
     * V2b review queue — tenants whose email-verification request the domain
     * gate declined (contact_email domain did not match a registered OIDC web
     * origin). SUPER_ADMIN only (enforced in the service).
     */
    @GetMapping("/verification-review-queue")
    public ResponseEntity<List<tech.cwvermaak.weldforge.service.TenantVerificationService.ReviewQueueEntry>>
            verificationReviewQueue() {
        return ResponseEntity.ok(tenantVerificationService.tenantsAwaitingReview());
    }

    /**
     * V2b: a super-admin vouches for a queued tenant; the challenge is issued
     * (bypassing the gate) and the review flag cleared. SUPER_ADMIN only.
     */
    @PostMapping("/{id}/approve-verification-review")
    public ResponseEntity<Void> approveVerificationReview(@PathVariable Long id) {
        tenantVerificationService.approveVerificationReview(id);
        return ResponseEntity.accepted().build();
    }

    /**
     * V2b/V2c: a super-admin clears a review flag without issuing a challenge —
     * for a watchword auto-flag (V2c) or any review judged benign. SUPER_ADMIN.
     */
    @PostMapping("/{id}/dismiss-verification-review")
    public ResponseEntity<Void> dismissVerificationReview(@PathVariable Long id) {
        tenantVerificationService.dismissVerificationReview(id);
        return ResponseEntity.noContent().build();
    }

    // -- Social providers ---------------------------------------------

    @GetMapping("/{id}/social-providers")
    public ResponseEntity<List<SocialProviderDto>> listProviders(@PathVariable Long id) {
        return ResponseEntity.ok(tenantService.listProviders(id));
    }

    /**
     * Upsert — POST creates or updates the provider row for (tenant, provider).
     * This keeps the admin UX simple: one row per (tenant, provider) enforced
     * by the DB unique constraint, and callers don't need to track IDs.
     */
    @PostMapping("/{id}/social-providers")
    public ResponseEntity<SocialProviderDto> upsertProvider(
            @PathVariable Long id,
            @RequestBody SocialProviderDto dto) {
        return ResponseEntity.ok(tenantService.upsertProvider(id, dto));
    }

    @DeleteMapping("/{id}/social-providers/{provider}")
    public ResponseEntity<Void> deleteProvider(
            @PathVariable Long id,
            @PathVariable SocialProviderType provider) {
        tenantService.deleteProvider(id, provider);
        return ResponseEntity.noContent().build();
    }

    /**
     * Test connection (WF-38): reach the provider and record the result. A
     * success clears the broken flag and is the gate that lets the provider be
     * enabled; a failure marks it broken so sign-in withholds it.
     */
    @PostMapping("/{id}/social-providers/{provider}/test-connection")
    public ResponseEntity<SocialProviderDto> testSocialProvider(
            @PathVariable Long id,
            @PathVariable SocialProviderType provider) {
        return ResponseEntity.ok(tenantService.verifyProvider(id, provider));
    }

    // -- Sign-in routing rules (home-realm discovery, WF-40) ----------

    @GetMapping("/{id}/signin-rules")
    public ResponseEntity<List<tech.cwvermaak.weldforge.model.dto.SignInRuleDto>> listSignInRules(
            @PathVariable Long id) {
        return ResponseEntity.ok(signInRuleService.list(id));
    }

    @PostMapping("/{id}/signin-rules")
    public ResponseEntity<tech.cwvermaak.weldforge.model.dto.SignInRuleDto> upsertSignInRule(
            @PathVariable Long id,
            @RequestBody tech.cwvermaak.weldforge.model.dto.SignInRuleDto dto) {
        return ResponseEntity.ok(signInRuleService.upsert(id, dto));
    }

    @DeleteMapping("/{id}/signin-rules/{ruleId}")
    public ResponseEntity<Void> deleteSignInRule(@PathVariable Long id, @PathVariable Long ruleId) {
        signInRuleService.delete(id, ruleId);
        return ResponseEntity.noContent().build();
    }

    /** Admin "Try it": which rule wins for this email, without a live sign-in. */
    @GetMapping("/{id}/signin-rules/preview")
    public ResponseEntity<tech.cwvermaak.weldforge.model.dto.SignInRuleDto> previewSignInRule(
            @PathVariable Long id, @RequestParam String email) {
        return signInRuleService.preview(id, email)
                .map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.noContent().build());
    }

    // -- SAML providers -----------------------------------------------

    @GetMapping("/{id}/saml-providers")
    public ResponseEntity<List<SamlProviderDto>> listSamlProviders(@PathVariable Long id) {
        return ResponseEntity.ok(tenantSamlService.list(id));
    }

    @PostMapping("/{id}/saml-providers")
    public ResponseEntity<SamlProviderDto> upsertSamlProvider(
            @PathVariable Long id,
            @RequestBody SamlProviderDto dto) {
        return ResponseEntity.ok(tenantSamlService.upsert(id, dto));
    }

    @DeleteMapping("/{id}/saml-providers/{providerKey}")
    public ResponseEntity<Void> deleteSamlProvider(
            @PathVariable Long id,
            @PathVariable String providerKey) {
        tenantSamlService.delete(id, providerKey);
        return ResponseEntity.noContent().build();
    }

    /**
     * PRD SAM-05: import an upstream IdP's metadata by pasted XML or URL.
     * Returns a populated {@link SamlProviderDto} with idpEntityId,
     * idpSsoUrl, idpSloUrl, and the signing certificate extracted. The
     * admin reviews and submits the create form as usual.
     */
    @PostMapping("/{id}/saml-providers/import-metadata")
    public ResponseEntity<SamlProviderDto> importSamlProviderMetadata(
            @PathVariable Long id,
            @RequestBody Map<String, String> body) {
        // The URL form makes this server fetch an address the caller chooses;
        // it must not be reachable by an ordinary signed-in user.
        tenantAccessor.requireTenantAdmin();
        String xml = body != null ? body.get("metadataXml") : null;
        String url = body != null ? body.get("metadataUrl") : null;

        SamlMetadataParser.ParsedMetadata parsed;
        if (xml != null && !xml.isBlank()) {
            parsed = samlMetadataParser.parseXml(xml);
        } else if (url != null && !url.isBlank()) {
            parsed = samlMetadataParser.importFromUrl(url);
        } else {
            throw new IllegalArgumentException("Provide metadataXml or metadataUrl");
        }

        if (parsed.kind() != SamlMetadataParser.ParsedKind.IDP) {
            throw new IllegalArgumentException(
                    "Metadata describes an SP, not an IdP — use /api/admin/saml/service-providers/import-metadata");
        }
        // tenantId is set at persistence time; the DTO returned here is a
        // pre-fill for the form, not yet bound to a specific tenant row.
        SamlProviderDto dto = parsed.idpDto();
        dto.setTenantId(id);
        return ResponseEntity.ok(dto);
    }

    // -- Twilio provider ----------------------------------------------

    @GetMapping("/{id}/twilio")
    public ResponseEntity<TwilioProviderDto> getTwilio(@PathVariable Long id) {
        TwilioProviderDto dto = tenantTwilioService.get(id);
        return dto == null ? ResponseEntity.noContent().build() : ResponseEntity.ok(dto);
    }

    @PostMapping("/{id}/twilio")
    public ResponseEntity<TwilioProviderDto> upsertTwilio(
            @PathVariable Long id,
            @RequestBody TwilioProviderDto dto) {
        return ResponseEntity.ok(tenantTwilioService.upsert(id, dto));
    }

    @PutMapping("/{id}/twilio")
    public ResponseEntity<TwilioProviderDto> updateTwilio(
            @PathVariable Long id,
            @RequestBody TwilioProviderDto dto) {
        return ResponseEntity.ok(tenantTwilioService.upsert(id, dto));
    }

    @DeleteMapping("/{id}/twilio")
    public ResponseEntity<Void> deleteTwilio(@PathVariable Long id) {
        tenantTwilioService.delete(id);
        return ResponseEntity.noContent().build();
    }

    // -- MFA policy (MFA-03 / MFA-04 / SSO-05) ------------------------

    @GetMapping("/{id}/mfa-policy")
    public ResponseEntity<MfaPolicyDto> getMfaPolicy(@PathVariable Long id) {
        return ResponseEntity.ok(tenantMfaPolicyService.get(id));
    }

    @PostMapping("/{id}/mfa-policy")
    public ResponseEntity<MfaPolicyDto> upsertMfaPolicy(
            @PathVariable Long id,
            @RequestBody MfaPolicyDto dto) {
        return ResponseEntity.ok(tenantMfaPolicyService.upsert(id, dto));
    }

    @PutMapping("/{id}/mfa-policy")
    public ResponseEntity<MfaPolicyDto> updateMfaPolicy(
            @PathVariable Long id,
            @RequestBody MfaPolicyDto dto) {
        return ResponseEntity.ok(tenantMfaPolicyService.upsert(id, dto));
    }

    // -- Federation rules (PRD FED-02 / FED-04) -----------------------

    @GetMapping("/{id}/federation-rules")
    public ResponseEntity<FederationRulesDto> getFederationRules(@PathVariable Long id) {
        return ResponseEntity.ok(tenantFederationRulesService.get(id));
    }

    @PostMapping("/{id}/federation-rules")
    public ResponseEntity<FederationRulesDto> upsertFederationRules(
            @PathVariable Long id,
            @RequestBody FederationRulesDto dto) {
        return ResponseEntity.ok(tenantFederationRulesService.upsert(id, dto));
    }

    @PutMapping("/{id}/federation-rules")
    public ResponseEntity<FederationRulesDto> updateFederationRules(
            @PathVariable Long id,
            @RequestBody FederationRulesDto dto) {
        return ResponseEntity.ok(tenantFederationRulesService.upsert(id, dto));
    }

    // -- LDAP / AD providers (PRD DIR-01 / DIR-02) --------------------

    @GetMapping("/{id}/ldap-providers")
    public ResponseEntity<List<LdapProviderDto>> listLdap(@PathVariable Long id) {
        return ResponseEntity.ok(tenantLdapService.list(id));
    }

    @PostMapping("/{id}/ldap-providers")
    public ResponseEntity<LdapProviderDto> createLdap(@PathVariable Long id,
                                                       @RequestBody LdapProviderDto dto) {
        return ResponseEntity.ok(tenantLdapService.create(id, dto));
    }

    @PutMapping("/{id}/ldap-providers/{providerId}")
    public ResponseEntity<LdapProviderDto> updateLdap(@PathVariable Long id,
                                                       @PathVariable Long providerId,
                                                       @RequestBody LdapProviderDto dto) {
        return ResponseEntity.ok(tenantLdapService.update(id, providerId, dto));
    }

    @DeleteMapping("/{id}/ldap-providers/{providerId}")
    public ResponseEntity<Void> deleteLdap(@PathVariable Long id,
                                            @PathVariable Long providerId) {
        tenantLdapService.delete(id, providerId);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/{id}/ldap-providers/{providerId}/test-connection")
    public ResponseEntity<Map<String, Object>> testLdap(@PathVariable Long id,
                                                         @PathVariable Long providerId) {
        boolean ok = tenantLdapService.testConnection(id, providerId);
        return ResponseEntity.ok(Map.of("success", ok));
    }

    // -- CRM providers (PRD §3.10 CRM-01..CRM-04) ---------------------

    @GetMapping("/{id}/crm-providers")
    public ResponseEntity<List<CrmProviderDto>> listCrm(@PathVariable Long id) {
        return ResponseEntity.ok(tenantCrmService.list(id));
    }

    @PostMapping("/{id}/crm-providers")
    public ResponseEntity<CrmProviderDto> createCrm(@PathVariable Long id,
                                                     @RequestBody CrmProviderDto dto) {
        return ResponseEntity.ok(tenantCrmService.create(id, dto));
    }

    @PutMapping("/{id}/crm-providers/{providerId}")
    public ResponseEntity<CrmProviderDto> updateCrm(@PathVariable Long id,
                                                     @PathVariable Long providerId,
                                                     @RequestBody CrmProviderDto dto) {
        return ResponseEntity.ok(tenantCrmService.update(id, providerId, dto));
    }

    @DeleteMapping("/{id}/crm-providers/{providerId}")
    public ResponseEntity<Void> deleteCrm(@PathVariable Long id,
                                           @PathVariable Long providerId) {
        tenantCrmService.delete(id, providerId);
        return ResponseEntity.noContent().build();
    }
}
