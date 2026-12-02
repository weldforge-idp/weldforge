package tech.cwvermaak.weldforge.config.oauth;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import tech.cwvermaak.weldforge.model.SocialProviderType;
import tech.cwvermaak.weldforge.model.Tenant;
import tech.cwvermaak.weldforge.model.TenantSocialProvider;
import tech.cwvermaak.weldforge.repository.TenantSocialProviderRepository;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Huawei ID wiring: the client registration must carry Huawei's own endpoints
 * from its discovery document, no userinfo endpoint (claims ride in the ID
 * token, as with Apple), and client_secret_post — Huawei's discovery lists only
 * that token-auth method and rejects HTTP Basic.
 */
class DatabaseClientRegistrationHuaweiTest {

    private final TenantSocialProviderRepository repo = mock(TenantSocialProviderRepository.class);
    private final DatabaseClientRegistrationRepository registrations =
            new DatabaseClientRegistrationRepository(repo);

    private void stub(SocialProviderType type) {
        TenantSocialProvider cfg = TenantSocialProvider.builder()
                .tenant(Tenant.builder().id(1L).slug("acme").name("Acme").build())
                .provider(type).clientId("cid").clientSecret("secret").enabled(true).build();
        when(repo.findByTenant_SlugAndProviderAndEnabledTrue(eq("acme"), eq(type)))
                .thenReturn(Optional.of(cfg));
    }

    @Test
    @DisplayName("Huawei registration carries its discovery endpoints, no userinfo, and client_secret_post")
    void huawei_wiring() {
        stub(SocialProviderType.HUAWEI);

        ClientRegistration reg = registrations.findByRegistrationId("acme-huawei");

        assertThat(reg).isNotNull();
        assertThat(reg.getProviderDetails().getAuthorizationUri())
                .isEqualTo("https://oauth-login.cloud.huawei.com/oauth2/v3/authorize");
        assertThat(reg.getProviderDetails().getTokenUri())
                .isEqualTo("https://oauth-login.cloud.huawei.com/oauth2/v3/token");
        assertThat(reg.getProviderDetails().getJwkSetUri())
                .isEqualTo("https://oauth-login.cloud.huawei.com/oauth2/v3/certs");
        assertThat(reg.getProviderDetails().getIssuerUri())
                .isEqualTo("https://accounts.huawei.com");
        // No userinfo endpoint — OIDC claims come from the ID token.
        assertThat(reg.getProviderDetails().getUserInfoEndpoint().getUri()).isNull();
        assertThat(reg.getProviderDetails().getUserInfoEndpoint().getUserNameAttributeName()).isEqualTo("sub");
        assertThat(reg.getClientAuthenticationMethod()).isEqualTo(ClientAuthenticationMethod.CLIENT_SECRET_POST);
        assertThat(reg.getScopes()).contains("openid", "profile", "email");
        assertThat(reg.getRedirectUri()).isEqualTo("{baseUrl}/login/oauth2/code/{registrationId}");
    }

    @Test
    @DisplayName("other providers still use HTTP Basic — the POST method is Huawei-specific")
    void others_stay_basic() {
        stub(SocialProviderType.GOOGLE);

        ClientRegistration reg = registrations.findByRegistrationId("acme-google");

        assertThat(reg).isNotNull();
        assertThat(reg.getClientAuthenticationMethod()).isEqualTo(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
    }
}
