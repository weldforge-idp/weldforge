package tech.cwvermaak.weldforge.config;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import tech.cwvermaak.weldforge.model.SocialProviderType;
import tech.cwvermaak.weldforge.service.TenantService;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

/**
 * WF-47: the failure handler marks a provider broken ONLY for upstream
 * credential errors, never for user-side refusals, and always preserves the
 * default {@code /login?error} redirect.
 */
class OAuth2LoginFailureHandlerTest {

    private final TenantService tenantService = mock(TenantService.class);
    private final OAuth2LoginFailureHandler handler = new OAuth2LoginFailureHandler(tenantService);

    private MockHttpServletResponse invoke(String uri, AuthenticationException ex) throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setRequestURI(uri);
        MockHttpServletResponse resp = new MockHttpServletResponse();
        handler.onAuthenticationFailure(req, resp, ex);
        return resp;
    }

    private static OAuth2AuthenticationException oauthError(String code) {
        return new OAuth2AuthenticationException(new OAuth2Error(code));
    }

    @Test
    @DisplayName("invalid_client marks the provider broken for the callback's tenant+provider")
    void invalidClient_marksBroken() throws Exception {
        MockHttpServletResponse resp = invoke("/login/oauth2/code/acme-google", oauthError("invalid_client"));

        verify(tenantService).markSocialProviderBrokenFromLogin("acme", SocialProviderType.GOOGLE, "invalid_client");
        assertThat(resp.getRedirectedUrl()).isEqualTo("/login?error");
    }

    @Test
    @DisplayName("unauthorized_client also marks broken, and a hyphenated slug parses correctly")
    void unauthorizedClient_hyphenSlug() throws Exception {
        invoke("/login/oauth2/code/counteract-studios-microsoft", oauthError("unauthorized_client"));
        verify(tenantService).markSocialProviderBrokenFromLogin(
                eq("counteract-studios"), eq(SocialProviderType.MICROSOFT), eq("unauthorized_client"));
    }

    @Test
    @DisplayName("access_denied (user cancelled) never marks a provider broken")
    void accessDenied_doesNotMark() throws Exception {
        MockHttpServletResponse resp = invoke("/login/oauth2/code/acme-google", oauthError("access_denied"));
        verifyNoInteractions(tenantService);
        assertThat(resp.getRedirectedUrl()).isEqualTo("/login?error");
    }

    @Test
    @DisplayName("a domain-gate denial (user-side) never marks a provider broken")
    void domainNotAllowed_doesNotMark() throws Exception {
        invoke("/login/oauth2/code/acme-google", oauthError("domain_not_allowed"));
        verifyNoInteractions(tenantService);
    }

    @Test
    @DisplayName("a non-OAuth2 authentication failure is ignored by the side effect")
    void nonOAuth2_ignored() throws Exception {
        MockHttpServletResponse resp = invoke("/login/oauth2/code/acme-google", new BadCredentialsException("x"));
        verifyNoInteractions(tenantService);
        assertThat(resp.getRedirectedUrl()).isEqualTo("/login?error");
    }

    @Test
    @DisplayName("a credential error with an unparseable registrationId marks nothing but still redirects")
    void unparseableRegistrationId() throws Exception {
        MockHttpServletResponse resp = invoke("/login/oauth2/code/garbage", oauthError("invalid_client"));
        verifyNoInteractions(tenantService);
        assertThat(resp.getRedirectedUrl()).isEqualTo("/login?error");
    }

    @Test
    @DisplayName("a failure while marking broken never breaks the user's redirect")
    void sideEffectThrows_stillRedirects() throws Exception {
        doThrow(new RuntimeException("db down")).when(tenantService)
                .markSocialProviderBrokenFromLogin(any(), any(), any());
        MockHttpServletResponse resp = invoke("/login/oauth2/code/acme-google", oauthError("invalid_client"));
        assertThat(resp.getRedirectedUrl()).isEqualTo("/login?error");
    }
}
