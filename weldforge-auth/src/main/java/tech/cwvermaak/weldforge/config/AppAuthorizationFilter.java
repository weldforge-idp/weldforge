package tech.cwvermaak.weldforge.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.filter.OncePerRequestFilter;
import tech.cwvermaak.weldforge.config.tenant.TenantContext;
import tech.cwvermaak.weldforge.model.AdminRole;
import tech.cwvermaak.weldforge.model.AppClient;
import tech.cwvermaak.weldforge.model.ServiceAccount;
import tech.cwvermaak.weldforge.repository.AppClientRepository;
import tech.cwvermaak.weldforge.repository.ServiceAccountRepository;
import tech.cwvermaak.weldforge.service.security.ApiKeyHasher;

import java.io.IOException;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Authenticates callers presenting an API key or service-account token in
 * the {@code x-app-authorization} header (PRD TOK-01/02/03).
 *
 * <p>Two identity types live on the same header:
 * <ul>
 *   <li>{@code wf_live_*} — {@link AppClient} API key, hashed lookup, no
 *       admin role, enforces optional {path, methods} scopes.
 *   <li>{@code wf_svc_*} — {@link ServiceAccount} token, hashed lookup,
 *       populates {@link AdminRole} in {@link TenantContext}, and fails if
 *       expired.
 * </ul>
 *
 * <p>Legacy plaintext keys from before V23 are still accepted via a
 * fallback lookup against {@code api_key} so unrotated integrations keep
 * working. Rotating the key swaps the row to hash-only storage.
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class AppAuthorizationFilter extends OncePerRequestFilter {

    private final AppClientRepository appClientRepository;
    private final ServiceAccountRepository serviceAccountRepository;

    private static final AntPathMatcher PATH_MATCHER = new AntPathMatcher();

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {

        String path = request.getRequestURI();

        // Public paths — skip the app-authorization header check.
        // NOTE: /v3/api-docs, /swagger-ui and /swagger-ui.html are
        // intentionally NOT listed here. SECURITY_AUDIT_2026-04-15.md
        // MEDIUM-1 — the OpenAPI spec and interactive Swagger UI were
        // previously anonymously reachable, which handed an attacker a
        // complete map of the API. They now require a valid app-client
        // key.
        //
        // /api/auth/** is exempt because the SPA reaches it pre-login from
        // a browser — login, register, refresh, forgot-password,
        // reset-password, verify-email, and the public per-tenant
        // branding/social-providers/saml-providers GETs that the login
        // screen renders before the user has any credentials. The Spring
        // Security chain matches this allowlist (SecurityConfig permits
        // /api/auth/**); per-user authentication is enforced by the JWT
        // filter on the endpoints inside that namespace that need it
        // (e.g. /me, /logout-all).
        if (path.startsWith("/login")
                || path.startsWith("/oauth2")
                || path.equals("/error")
                || path.equals("/health")          // public liveness probe
                || path.startsWith("/actuator/")
                || path.startsWith("/api/auth/")   // SPA pre-login + auth flows
                || path.startsWith("/t/")          // per-tenant OIDC + SAML IdP
                // The same tenant discovery document at the two URLs an
                // OAuth client builds before the /t/ one (RFC 8414 3.1).
                // Exempt here as well as permitted in SecurityConfig:
                // these are two independent allow-lists, and a path on
                // one but not the other answers 403 to a caller that by
                // definition holds no credential yet. Caught by
                // OidcConformanceRegressionIntegrationTest asserting the
                // status, not merely that something answered.
                || path.startsWith("/.well-known/oauth-authorization-server")
                || path.startsWith("/.well-known/openid-configuration")
                || path.startsWith("/saml2/")      // SAML SP login
                || path.startsWith("/scim/v2/")    // SCIM (has its own auth filter)
                // The order funnel is called by a browser on www.weldforge.org
                // and payment webhooks by the gateway; neither can hold an
                // app-client key. SecurityConfig has always permitted both, but
                // until 2026-09-11 this filter still demanded the header, so
                // every self-serve order and every gateway webhook got a 403.
                // Webhooks are authenticated by their signature header; orders
                // are validated (B-API-2) and rate limited per IP.
                || path.equals("/api/public/orders") || path.startsWith("/api/public/orders/")
                // Self-service trial sign-up: anonymous, browser/agent facing,
                // validated (B-API-2) and rate limited per IP like the order funnel.
                || path.equals("/api/public/signup") || path.startsWith("/api/public/signup/")
                || path.startsWith("/api/webhooks/")
                || path.startsWith("/webjars/")) {
            filterChain.doFilter(request, response);
            return;
        }

        String header = request.getHeader("x-app-authorization");
        if (header == null || header.isBlank()) {
            // Admin endpoints are authenticated by the JWT filter, which
            // populates SecurityContextHolder + TenantContext from the
            // bearer token. The SPA reaches /api/admin/** from a browser
            // and cannot safely carry an app-client key (SECURITY_AUDIT
            // CRITICAL-1: anything baked into the JS bundle leaks). When
            // no header is present, defer to the JWT filter and Spring
            // Security; service accounts (wf_svc_*) still go through the
            // header-validation path below when they DO present the
            // header.
            if (path.startsWith("/api/admin/")) {
                filterChain.doFilter(request, response);
                return;
            }
            deny(request, response, "Missing or invalid x-app-authorization header");
            return;
        }

        // Service-account path: wf_svc_* → carries admin role.
        if (header.startsWith(ApiKeyHasher.SERVICE_ACCOUNT_PREFIX)) {
            Optional<ServiceAccount> saOpt =
                    serviceAccountRepository.findByTokenHashAndEnabledTrue(ApiKeyHasher.hash(header));
            if (saOpt.isEmpty()) {
                deny(request, response, "Invalid service account token");
                return;
            }
            ServiceAccount sa = saOpt.get();
            if (sa.getExpiresAt() != null && sa.getExpiresAt().isBefore(LocalDateTime.now())) {
                deny(request, response, "Service account token expired");
                return;
            }
            if (sa.getTenant() != null) {
                TenantContext.set(sa.getTenant().getSlug(), sa.getTenant().getId(), sa.getAdminRole());
            }
            // Actor identity for the cross-tenant selector (X-WF-Tenant).
            TenantContext.setActorServiceAccount(sa.getId());
            // Service accounts get a SecurityContext authentication so the
            // controller layer's standard @PreAuthorize / tenantAccessor
            // guards treat them as first-class admin callers.
            var authn = new UsernamePasswordAuthenticationToken(
                    "svc:" + sa.getId(),
                    null,
                    List.of(new SimpleGrantedAuthority("ROLE_SERVICE_ACCOUNT")));
            SecurityContextHolder.getContext().setAuthentication(authn);
            filterChain.doFilter(request, response);
            return;
        }

        // App-client path: wf_live_* — hashed lookup only. The plaintext
        // fallback that existed as a V23 grace-period helper was removed
        // following SECURITY_AUDIT_2026-04-15.md CRITICAL-1: any legacy
        // unhashed row in app_clients is treated as revoked. Rotate stale
        // keys through POST /api/admin/app-clients/{id}/rotate.
        Optional<AppClient> clientOpt =
                appClientRepository.findByApiKeyHashAndEnabledTrue(ApiKeyHasher.hash(header));
        if (clientOpt.isEmpty()) {
            deny(request, response, "Missing or invalid x-app-authorization header");
            return;
        }

        AppClient client = clientOpt.get();
        if (!isWithinScope(client, request)) {
            deny(request, response, "API key not authorised for this path/method");
            return;
        }
        if (client.getTenant() != null) {
            TenantContext.set(client.getTenant().getSlug(), client.getTenant().getId(), false);
        }
        filterChain.doFilter(request, response);
    }

    /**
     * PRD TOK-02. When {@code scopes} is empty the key has no restriction
     * (backward-compat default). Otherwise the request must match at least
     * one {path, methods} entry.
     */
    @SuppressWarnings("unchecked")
    private boolean isWithinScope(AppClient client, HttpServletRequest request) {
        List<Map<String, Object>> scopes = client.getScopes();
        if (scopes == null || scopes.isEmpty()) return true;

        String reqPath = request.getRequestURI();
        String reqMethod = request.getMethod().toUpperCase();

        for (Map<String, Object> scope : scopes) {
            Object pathPattern = scope.get("path");
            if (!(pathPattern instanceof String p)) continue;
            if (!PATH_MATCHER.match(p, reqPath)) continue;

            Object methods = scope.get("methods");
            if (methods == null) return true;
            if (methods instanceof List<?> list) {
                boolean any = list.stream()
                        .filter(m -> m != null)
                        .map(Object::toString)
                        .map(String::toUpperCase)
                        .anyMatch(m -> m.equals("*") || m.equals(reqMethod));
                if (any) return true;
            }
        }
        return false;
    }

    /** A 403 problem document (CONF-7.3); this used to be a bare text body. */
    private static void deny(HttpServletRequest request, HttpServletResponse response, String msg)
            throws IOException {
        ApiProblem.write(response, ApiProblem.body(
                org.springframework.http.HttpStatus.FORBIDDEN, "forbidden", msg, request));
    }
}
