package tech.cwvermaak.weldforge.service;

import jakarta.persistence.EntityNotFoundException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tech.cwvermaak.weldforge.config.tenant.PublicHostProperties;
import tech.cwvermaak.weldforge.config.tenant.TenantAccessor;
import tech.cwvermaak.weldforge.model.SocialProviderType;
import tech.cwvermaak.weldforge.model.Tenant;
import tech.cwvermaak.weldforge.model.TenantSocialProvider;
import tech.cwvermaak.weldforge.model.dto.SocialProviderDto;
import tech.cwvermaak.weldforge.repository.OidcClientRepository;
import tech.cwvermaak.weldforge.repository.RefreshTokenRepository;
import tech.cwvermaak.weldforge.repository.TenantRepository;
import tech.cwvermaak.weldforge.repository.TenantSlugHoldbackRepository;
import tech.cwvermaak.weldforge.repository.TenantSocialProviderRepository;
import tech.cwvermaak.weldforge.repository.UserRepository;
import tech.cwvermaak.weldforge.service.audit.AuditService;
import tech.cwvermaak.weldforge.service.provider.ProviderVerifier;
import tech.cwvermaak.weldforge.service.security.BreachedPasswordScreen;
import tech.cwvermaak.weldforge.service.security.PasswordPolicyOverrideValidator;
import tech.cwvermaak.weldforge.service.security.PasswordPolicyProperties;
import tech.cwvermaak.weldforge.service.security.PasswordPolicyService;

import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * WF-38 (P2): verify-before-enable, the broken flag, and the write-only secret
 * hint, all exercised through {@link TenantService} with a mocked
 * {@link ProviderVerifier} (no network).
 */
class TenantServiceProviderVerifyTest {

    private final TenantAccessor accessor = mock(TenantAccessor.class);
    private final TenantRepository tenantRepository = mock(TenantRepository.class);
    private final TenantSocialProviderRepository socialRepo = mock(TenantSocialProviderRepository.class);
    private final AuditService auditService = mock(AuditService.class);
    private final ProviderVerifier providerVerifier = mock(ProviderVerifier.class);
    private final PublicHostProperties publicHost = publicHost();

    private final TenantService service = new TenantService(
            accessor, tenantRepository, socialRepo, mock(UserRepository.class),
            mock(RefreshTokenRepository.class), mock(TenantSlugHoldbackRepository.class),
            auditService, publicHost,
            new TenantSlugValidator(publicHost, mock(TenantSlugHoldbackRepository.class)),
            mock(SlugWatchwordPolicy.class),
            new PasswordPolicyOverrideValidator(),
            new PasswordPolicyService(new PasswordPolicyProperties(), BreachedPasswordScreen.DISABLED),
            mock(OidcClientRepository.class),
            providerVerifier);

    private static Tenant acme() {
        return Tenant.builder().id(7L).slug("acme").name("Acme").build();
    }

    private TenantSocialProvider row(boolean broken, boolean enabled) {
        return TenantSocialProvider.builder()
                .id(5L).tenant(acme()).provider(SocialProviderType.GOOGLE)
                .clientId("cid").clientSecret("supersecretXYZ4f2a")
                .broken(broken).enabled(enabled).build();
    }

    @Test
    @DisplayName("a successful Test connection clears broken and stamps lastVerifiedAt")
    void verify_success_clears_broken() {
        TenantSocialProvider r = row(true, false);
        when(tenantRepository.findById(7L)).thenReturn(Optional.of(acme()));
        when(socialRepo.findByTenantIdAndProvider(7L, SocialProviderType.GOOGLE)).thenReturn(Optional.of(r));
        when(providerVerifier.verify(r)).thenReturn(ProviderVerifier.Outcome.reached("accounts.google.com"));

        SocialProviderDto dto = service.verifyProvider(7L, SocialProviderType.GOOGLE);

        assertThat(r.getBroken()).isFalse();
        assertThat(r.getLastVerifiedAt()).isNotNull();
        assertThat(r.getLastVerifyError()).isNull();
        assertThat(dto.getBroken()).isFalse();
    }

    @Test
    @DisplayName("a failed Test connection marks the provider broken and records why")
    void verify_failure_marks_broken() {
        TenantSocialProvider r = row(false, true);
        when(tenantRepository.findById(7L)).thenReturn(Optional.of(acme()));
        when(socialRepo.findByTenantIdAndProvider(7L, SocialProviderType.GOOGLE)).thenReturn(Optional.of(r));
        when(providerVerifier.verify(r)).thenReturn(ProviderVerifier.Outcome.refused("Could not reach host"));

        service.verifyProvider(7L, SocialProviderType.GOOGLE);

        assertThat(r.getBroken()).isTrue();
        assertThat(r.getLastVerifyError()).isEqualTo("Could not reach host");
    }

    @Test
    @DisplayName("a new provider cannot be created already enabled — verify first")
    void new_provider_enabled_is_refused() {
        when(tenantRepository.findById(7L)).thenReturn(Optional.of(acme()));
        when(socialRepo.findByTenantIdAndProvider(7L, SocialProviderType.GOOGLE)).thenReturn(Optional.empty());

        SocialProviderDto dto = SocialProviderDto.builder()
                .provider(SocialProviderType.GOOGLE).clientId("cid").clientSecret("sek").enabled(true).build();

        assertThatThrownBy(() -> service.upsertProvider(7L, dto))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Test connection");
    }

    @Test
    @DisplayName("a broken provider cannot be re-enabled until a verify clears it")
    void broken_provider_enable_is_refused() {
        TenantSocialProvider r = row(true, false);
        when(tenantRepository.findById(7L)).thenReturn(Optional.of(acme()));
        when(socialRepo.findByTenantIdAndProvider(7L, SocialProviderType.GOOGLE)).thenReturn(Optional.of(r));

        SocialProviderDto dto = SocialProviderDto.builder()
                .provider(SocialProviderType.GOOGLE).clientId("cid").enabled(true).build();

        assertThatThrownBy(() -> service.upsertProvider(7L, dto))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("broken");
    }

    @Test
    @DisplayName("the admin list shows a last-4 hint, never the full secret")
    void list_exposes_hint_not_secret() {
        when(tenantRepository.findById(7L)).thenReturn(Optional.of(acme()));
        when(socialRepo.findByTenantId(7L)).thenReturn(List.of(row(false, true)));

        SocialProviderDto dto = service.listProviders(7L).get(0);

        assertThat(dto.getClientSecretHint()).isEqualTo("4f2a");
        assertThat(dto.getClientSecret()).isNull();
        // belt-and-braces: nothing in the dto carries the whole secret
        assertThat(dto.getClientSecretHint()).isNotEqualTo("supersecretXYZ4f2a");
    }

    @Test
    @DisplayName("the public list excludes broken providers and carries no operational state")
    void public_list_excludes_broken() {
        when(tenantRepository.findBySlug("acme")).thenReturn(Optional.of(acme()));
        when(socialRepo.findByTenantIdAndEnabledTrueAndBrokenFalse(7L)).thenReturn(List.of(row(false, true)));

        List<SocialProviderDto> out = service.listEnabledProvidersForSlug("acme");

        verify(socialRepo).findByTenantIdAndEnabledTrueAndBrokenFalse(7L);
        assertThat(out).hasSize(1);
        assertThat(out.get(0).getClientSecretHint()).isNull();
        assertThat(out.get(0).getBroken()).isNull();
        assertThat(out.get(0).getClientId()).isNull();
    }

    private static PublicHostProperties publicHost() {
        PublicHostProperties p = new PublicHostProperties();
        p.setBaseDomain("sso.weldforge.org");
        p.setScheme("https");
        return p;
    }
}
