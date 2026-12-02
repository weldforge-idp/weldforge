package tech.cwvermaak.weldforge.service;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tech.cwvermaak.weldforge.config.tenant.TenantAccessor;
import tech.cwvermaak.weldforge.model.SignInTargetKind;
import tech.cwvermaak.weldforge.model.Tenant;
import tech.cwvermaak.weldforge.model.TenantSignInRule;
import tech.cwvermaak.weldforge.model.dto.SignInRuleDto;
import tech.cwvermaak.weldforge.repository.TenantRepository;
import tech.cwvermaak.weldforge.repository.TenantSignInRuleRepository;
import tech.cwvermaak.weldforge.service.audit.AuditService;

import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * WF-40 (P4): home-realm discovery — first matching rule by rank wins, matched
 * exactly or by subdomain, and a rule never admits anyone (routing only).
 */
class TenantSignInRuleServiceTest {

    private final TenantSignInRuleRepository rules = mock(TenantSignInRuleRepository.class);
    private final TenantRepository tenantRepository = mock(TenantRepository.class);
    private final TenantAccessor accessor = mock(TenantAccessor.class);
    private final AuditService auditService = mock(AuditService.class);

    private final TenantSignInRuleService service =
            new TenantSignInRuleService(rules, tenantRepository, accessor, auditService);

    private static Tenant acme() {
        return Tenant.builder().id(7L).slug("acme").name("Acme").build();
    }

    private static TenantSignInRule rule(int rank, String domain, SignInTargetKind kind, String ref) {
        return TenantSignInRule.builder()
                .id((long) rank).tenant(acme()).rank(rank)
                .emailDomain(domain).targetKind(kind).targetRef(ref).enabled(true).build();
    }

    private void publicRules(TenantSignInRule... rs) {
        when(tenantRepository.findBySlug("acme")).thenReturn(Optional.of(acme()));
        when(rules.findByTenant_SlugAndEnabledTrueOrderByRankAscIdAsc("acme")).thenReturn(List.of(rs));
    }

    @Test
    @DisplayName("an email at a federated domain routes straight to its SAML provider")
    void matches_exact_domain() {
        publicRules(rule(0, "contoso.com", SignInTargetKind.SAML, "contoso"));
        Optional<SignInRuleDto> hit = service.resolve("acme", "jo@contoso.com");
        assertThat(hit).isPresent();
        assertThat(hit.get().getTargetKind()).isEqualTo(SignInTargetKind.SAML);
        assertThat(hit.get().getTargetRef()).isEqualTo("contoso");
    }

    @Test
    @DisplayName("a subdomain of a rule domain matches; an unrelated domain does not")
    void subdomain_matches_lookalike_does_not() {
        publicRules(rule(0, "contoso.com", SignInTargetKind.SAML, "contoso"));
        assertThat(service.resolve("acme", "jo@eu.contoso.com")).isPresent();
        assertThat(service.resolve("acme", "jo@notcontoso.com")).isEmpty();
        assertThat(service.resolve("acme", "jo@gmail.com")).isEmpty();
    }

    @Test
    @DisplayName("first rule by rank wins when more than one could match")
    void first_match_by_rank_wins() {
        publicRules(
                rule(0, "contoso.com", SignInTargetKind.SAML, "primary"),
                rule(1, "contoso.com", SignInTargetKind.SOCIAL, "microsoft"));
        assertThat(service.resolve("acme", "jo@contoso.com").get().getTargetRef()).isEqualTo("primary");
    }

    @Test
    @DisplayName("no email, or no rule, means show the normal list")
    void empty_when_nothing_matches() {
        publicRules(rule(0, "contoso.com", SignInTargetKind.SAML, "contoso"));
        assertThat(service.resolve("acme", "")).isEmpty();
        assertThat(service.resolve("acme", null)).isEmpty();
    }

    @Test
    @DisplayName("upsert rejects a rule with no domain or no target")
    void upsert_validates() {
        // Both cases throw during validation, before any domain lookup.
        when(tenantRepository.findById(7L)).thenReturn(Optional.of(acme()));

        SignInRuleDto noDomain = SignInRuleDto.builder()
                .targetKind(SignInTargetKind.SAML).targetRef("x").build();
        assertThatThrownBy(() -> service.upsert(7L, noDomain))
                .isInstanceOf(IllegalArgumentException.class);

        SignInRuleDto noTarget = SignInRuleDto.builder().emailDomain("contoso.com").build();
        assertThatThrownBy(() -> service.upsert(7L, noTarget))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
