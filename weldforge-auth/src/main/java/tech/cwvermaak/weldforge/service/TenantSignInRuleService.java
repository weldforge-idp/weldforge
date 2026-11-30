package tech.cwvermaak.weldforge.service;

import jakarta.persistence.EntityNotFoundException;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tech.cwvermaak.weldforge.config.tenant.TenantAccessor;
import tech.cwvermaak.weldforge.model.SignInTargetKind;
import tech.cwvermaak.weldforge.model.Tenant;
import tech.cwvermaak.weldforge.model.TenantSignInRule;
import tech.cwvermaak.weldforge.model.dto.SignInRuleDto;
import tech.cwvermaak.weldforge.repository.TenantRepository;
import tech.cwvermaak.weldforge.repository.TenantSignInRuleRepository;
import tech.cwvermaak.weldforge.service.audit.AuditEventTypes;
import tech.cwvermaak.weldforge.service.audit.AuditService;

import java.util.List;
import java.util.Optional;

/**
 * Home-realm-discovery rules (WF-40, P4): ordered {@code email-domain → provider}
 * routing, first match wins. {@link #resolve} is the public read the login page
 * uses to skip straight to a federated domain's provider; the rest is admin CRUD.
 *
 * <p>Routing only. It says <em>where</em> to send a sign-in, never <em>who</em>
 * may enter — that stays with {@code EmailDomainPolicy}. The two share
 * {@code EmailDomainPolicy.domainMatches} so they agree on what a domain is.
 */
@Service
@RequiredArgsConstructor
public class TenantSignInRuleService {

    private final TenantSignInRuleRepository rules;
    private final TenantRepository tenantRepository;
    private final TenantAccessor tenantAccessor;
    private final AuditService auditService;

    // -- admin ---------------------------------------------------------------

    public List<SignInRuleDto> list(Long tenantId) {
        tenantAccessor.requireAnyAdmin();
        Tenant t = requireTenant(tenantId);
        tenantAccessor.requireSameTenant(t.getId());
        return rules.findByTenantIdOrderByRankAscIdAsc(tenantId).stream()
                .map(TenantSignInRuleService::toDto).toList();
    }

    @Transactional
    public SignInRuleDto upsert(Long tenantId, SignInRuleDto dto) {
        tenantAccessor.requireTenantAdmin();
        Tenant tenant = requireTenant(tenantId);
        tenantAccessor.requireSameTenant(tenant.getId());

        String domain = normaliseDomain(dto.getEmailDomain());
        if (domain == null) throw new IllegalArgumentException("emailDomain is required");
        if (dto.getTargetKind() == null) throw new IllegalArgumentException("targetKind is required");
        if (dto.getTargetRef() == null || dto.getTargetRef().isBlank()) {
            throw new IllegalArgumentException("targetRef is required");
        }

        TenantSignInRule row = rules.findByTenantIdAndEmailDomain(tenantId, domain).orElse(null);
        boolean created = row == null;
        if (created) {
            row = TenantSignInRule.builder().tenant(tenant).emailDomain(domain).build();
        }
        row.setTargetKind(dto.getTargetKind());
        row.setTargetRef(dto.getTargetRef().trim());
        if (dto.getRank() != null) row.setRank(dto.getRank());
        if (dto.getEnabled() != null) row.setEnabled(dto.getEnabled());
        TenantSignInRule saved = rules.save(row);

        auditService.recordAdmin(AuditEventTypes.SIGNIN_RULE_UPSERT, null,
                AuditEventTypes.TARGET_SIGNIN_RULE, String.valueOf(saved.getId()),
                AuditService.meta("tenant", tenant.getSlug(), "domain", domain,
                        "target", saved.getTargetKind() + ":" + saved.getTargetRef(),
                        "created", String.valueOf(created)));
        return toDto(saved);
    }

    @Transactional
    public void delete(Long tenantId, Long ruleId) {
        tenantAccessor.requireTenantAdmin();
        Tenant tenant = requireTenant(tenantId);
        tenantAccessor.requireSameTenant(tenant.getId());
        TenantSignInRule row = rules.findById(ruleId)
                .filter(r -> r.getTenant().getId().equals(tenantId))
                .orElseThrow(() -> new EntityNotFoundException("Rule " + ruleId + " not found"));
        rules.delete(row);
        auditService.recordAdmin(AuditEventTypes.SIGNIN_RULE_DELETE, null,
                AuditEventTypes.TARGET_SIGNIN_RULE, String.valueOf(ruleId),
                AuditService.meta("tenant", tenant.getSlug(), "domain", row.getEmailDomain()));
    }

    /** Admin "Try it" preview — same evaluation as the public probe, by tenant id. */
    public Optional<SignInRuleDto> preview(Long tenantId, String email) {
        tenantAccessor.requireAnyAdmin();
        Tenant t = requireTenant(tenantId);
        tenantAccessor.requireSameTenant(t.getId());
        return resolveFor(rules.findByTenantIdOrderByRankAscIdAsc(tenantId), email);
    }

    // -- public --------------------------------------------------------------

    /**
     * The home realm for an email at this tenant, or empty to show the normal
     * list. Unauthenticated: this runs on the sign-in page before anyone has
     * proved anything, so it returns routing only — never who is allowed in.
     */
    public Optional<SignInRuleDto> resolve(String slug, String email) {
        Tenant t = tenantRepository.findBySlug(slug)
                .orElseThrow(() -> new EntityNotFoundException("Tenant " + slug + " not found"));
        return resolveFor(rules.findByTenant_SlugAndEnabledTrueOrderByRankAscIdAsc(t.getSlug()), email);
    }

    private static Optional<SignInRuleDto> resolveFor(List<TenantSignInRule> ordered, String email) {
        if (email == null || email.isBlank()) return Optional.empty();
        return ordered.stream()
                .filter(r -> Boolean.TRUE.equals(r.getEnabled()))
                .filter(r -> EmailDomainPolicy.domainMatches(r.getEmailDomain(), email))
                .findFirst()
                .map(TenantSignInRuleService::toDto);
    }

    // -- helpers -------------------------------------------------------------

    private Tenant requireTenant(Long tenantId) {
        return tenantRepository.findById(tenantId)
                .orElseThrow(() -> new EntityNotFoundException("Tenant " + tenantId + " not found"));
    }

    private static String normaliseDomain(String raw) {
        if (raw == null) return null;
        String d = raw.trim().toLowerCase();
        if (d.startsWith("@")) d = d.substring(1);
        if (d.startsWith(".")) d = d.substring(1);
        return d.isBlank() ? null : d;
    }

    private static SignInRuleDto toDto(TenantSignInRule r) {
        return SignInRuleDto.builder()
                .id(r.getId())
                .rank(r.getRank())
                .emailDomain(r.getEmailDomain())
                .targetKind(r.getTargetKind())
                .targetRef(r.getTargetRef())
                .enabled(r.getEnabled())
                .build();
    }
}
