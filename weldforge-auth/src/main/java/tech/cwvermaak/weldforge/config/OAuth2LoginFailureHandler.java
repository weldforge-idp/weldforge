package tech.cwvermaak.weldforge.config;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler;
import org.springframework.stereotype.Component;
import tech.cwvermaak.weldforge.config.oauth.SocialRegistrationId;
import tech.cwvermaak.weldforge.service.TenantService;

import java.io.IOException;
import java.util.Set;

/**
 * Failure handler for social (OAuth2) sign-in (WF-47). Its only added behaviour
 * is a side effect: when the upstream refused the exchange because the tenant's
 * configured client credentials are bad, mark that provider broken so the
 * public sign-in list stops offering it and the admin sees why (reusing WF-38's
 * broken-state). The user-facing redirect is unchanged — it delegates to the
 * same default Spring would use when no failure handler is set ({@code
 * /login?error}).
 *
 * <p>Discrimination is the whole point. Only genuine credential errors
 * ({@code invalid_client} / {@code unauthorized_client}) mark the provider
 * broken. A user cancelling consent ({@code access_denied}), a domain-gate or
 * directory denial, a seat-limit refusal, a stale callback, or any transient
 * upstream error must NOT disable a working provider for the whole tenant.
 */
@Component
@Slf4j
public class OAuth2LoginFailureHandler implements AuthenticationFailureHandler {

    /**
     * Upstream error codes that mean "the tenant's registered client id/secret
     * is rejected" — a provider-config fault only an admin can fix, never
     * something an end user triggered.
     */
    private static final Set<String> CREDENTIAL_ERROR_CODES = Set.of(
            "invalid_client", "unauthorized_client");

    private final TenantService tenantService;
    private final AuthenticationFailureHandler delegate;

    @Autowired
    public OAuth2LoginFailureHandler(TenantService tenantService) {
        // Reproduce Spring's default oauth2Login failure behaviour exactly.
        this(tenantService, new SimpleUrlAuthenticationFailureHandler("/login?error"));
    }

    OAuth2LoginFailureHandler(TenantService tenantService, AuthenticationFailureHandler delegate) {
        this.tenantService = tenantService;
        this.delegate = delegate;
    }

    @Override
    public void onAuthenticationFailure(HttpServletRequest request,
                                        HttpServletResponse response,
                                        AuthenticationException exception)
            throws IOException, ServletException {
        try {
            maybeMarkBroken(request, exception);
        } catch (RuntimeException e) {
            // A failure to record the broken state must never change what the
            // user sees — log and fall through to the normal redirect.
            log.warn("Could not evaluate social-provider broken-state on login failure: {}",
                    e.getMessage());
        }
        delegate.onAuthenticationFailure(request, response, exception);
    }

    private void maybeMarkBroken(HttpServletRequest request, AuthenticationException exception) {
        if (!(exception instanceof OAuth2AuthenticationException oae)) return;
        OAuth2Error error = oae.getError();
        if (error == null) return;
        String code = error.getErrorCode();
        if (code == null || !CREDENTIAL_ERROR_CODES.contains(code)) return;

        // The callback is /login/oauth2/code/{registrationId}; the id is the
        // last path segment and encodes {tenantSlug}-{provider}.
        SocialRegistrationId.parse(lastPathSegment(request.getRequestURI()))
                .ifPresent(rid -> tenantService.markSocialProviderBrokenFromLogin(
                        rid.tenantSlug(), rid.provider(), code));
    }

    private static String lastPathSegment(String uri) {
        if (uri == null || uri.isBlank()) return null;
        int slash = uri.lastIndexOf('/');
        return slash < 0 ? uri : uri.substring(slash + 1);
    }
}
