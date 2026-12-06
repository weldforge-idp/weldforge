package tech.cwvermaak.weldforge.config;

import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import tech.cwvermaak.weldforge.config.security.ApiAuthenticationEntryPoint;
import tech.cwvermaak.weldforge.config.security.ContentSecurityPolicy;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;
import tech.cwvermaak.weldforge.config.logging.MdcEnrichmentFilter;
import tech.cwvermaak.weldforge.config.oauth.DatabaseClientRegistrationRepository;
import tech.cwvermaak.weldforge.config.scim.ScimAuthenticationFilter;
import tech.cwvermaak.weldforge.config.saml.DatabaseRelyingPartyRegistrationRepository;
import tech.cwvermaak.weldforge.config.saml.SamlUserProvisioningSuccessHandler;
import tech.cwvermaak.weldforge.config.tenant.CrossTenantSelectorFilter;
import tech.cwvermaak.weldforge.config.tenant.TenantResolverFilter;

@Configuration
@EnableWebSecurity
@RequiredArgsConstructor
public class SecurityConfig {

    private final CustomOAuth2UserService customOAuth2UserService;
    private final CustomOidcUserService customOidcUserService;
    private final OAuth2LoginSuccessHandler oAuth2LoginSuccessHandler;
    private final OAuth2LoginFailureHandler oAuth2LoginFailureHandler;
    private final JwtAuthenticationFilter jwtAuthenticationFilter;
    private final AppAuthorizationFilter appAuthorizationFilter;
    private final TenantResolverFilter tenantResolverFilter;
    private final MdcEnrichmentFilter mdcEnrichmentFilter;
    private final ScimAuthenticationFilter scimAuthenticationFilter;
    private final CrossTenantSelectorFilter crossTenantSelectorFilter;
    private final tech.cwvermaak.weldforge.config.tenant.AdminAreaGateFilter adminAreaGateFilter;
    private final DatabaseClientRegistrationRepository clientRegistrationRepository;
    private final DatabaseRelyingPartyRegistrationRepository relyingPartyRegistrationRepository;
    private final SamlUserProvisioningSuccessHandler samlSuccessHandler;
    private final CorsProperties corsProperties;
    private final TenantOidcCorsConfigurationSource tenantOidcCorsConfigurationSource;
    private final ApiAuthenticationEntryPoint apiAuthenticationEntryPoint;

    // No AuthenticationManager bean here, deliberately.
    //
    // There used to be one returning AuthenticationConfiguration
    // .getAuthenticationManager(). Nothing injected it, and it was not inert:
    // the filter chain's ProviderManager takes the context's
    // AuthenticationManager bean as its PARENT, and that bean resolved back to
    // itself. Any authentication the chain's own providers did not resolve
    // therefore recursed until the stack ran out.
    //
    // Nothing exercised it while password login was the only path, because
    // AuthService authenticates directly. Social sign-in was the first caller,
    // and on 2026-10-11 a Google sign-in produced a 500 whitelabel page with
    // $Proxy.authenticate 409 frames deep. If an AuthenticationManager is ever
    // needed, build an explicit ProviderManager over real providers rather
    // than asking the configuration for one here.

    // passwordEncoder moved to PasswordEncoderConfig: defining it here made
    // every password-hashing bean depend on the whole filter chain, which
    // closed a dependency cycle the moment the chain needed a bean that
    // hashes. See that class.

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        UrlBasedCorsConfigurationSource staticCors = new UrlBasedCorsConfigurationSource();
        CorsConfiguration corsConfig = new CorsConfiguration();
        // Origins with a "*" host pattern (e.g. *.sso.weldforge.org for the
        // per-tenant auth subdomains) must go through addAllowedOriginPattern;
        // addAllowedOrigin only takes literal origins. Mixing both works.
        corsProperties.getAllowedOrigins().forEach(o -> {
            if (o != null && o.contains("*")) {
                corsConfig.addAllowedOriginPattern(o);
            } else if (o != null) {
                corsConfig.addAllowedOrigin(o);
            }
        });
        corsProperties.getAllowedMethods().forEach(corsConfig::addAllowedMethod);
        corsConfig.addAllowedHeader("*");
        corsConfig.setAllowCredentials(true);
        corsConfig.setMaxAge(corsProperties.getMaxAge());
        // The admin portal reads this to confirm an admin call acted in the
        // tenant it asked for; cross-origin (local dev) it is invisible unless
        // exposed.
        corsConfig.addExposedHeader(
                tech.cwvermaak.weldforge.config.tenant.CrossTenantSelectorFilter.ACTING_TENANT_HEADER);
        staticCors.registerCorsConfiguration("/**", corsConfig);

        // Composite CORS: the per-tenant OIDC surface (/t/{slug}/oauth2/* and
        // discovery) gets an allow-list computed from the tenant's registered
        // OIDC client web origins; every other path keeps the static
        // app.cors.allowed-origins config (admin SPA, marketing site).
        CorsConfigurationSource corsSource = request -> {
            CorsConfiguration oidc = tenantOidcCorsConfigurationSource.getCorsConfiguration(request);
            return oidc != null ? oidc : staticCors.getCorsConfiguration(request);
        };

        http
                .cors(cors -> cors.configurationSource(corsSource))
                .csrf(csrf -> csrf.disable())
                // CONF-7.2. Spring's defaults (nosniff, frame DENY, HSTS on
                // HTTPS, no-store) stay; this adds a nonce-based CSP for the
                // server-rendered pages and stops protocol URLs -- codes,
                // state, SAML payloads -- leaking to third parties in Referer.
                //
                // SAME_ORIGIN, not NO_REFERRER. Both withhold Referer from
                // third parties, which is the whole intent above. But under the
                // Fetch spec, a non-GET request from a no-referrer document
                // serialises its Origin header as "null" -- even when the
                // request is same-origin. Spring's CORS processor treats
                // "Origin: null" as cross-origin and refuses it, so every POST
                // from a page this service renders was answered 403 "Invalid
                // CORS request":
                //   - the OIDC consent form (/t/{slug}/oauth2/authorize/decide),
                //     so no first-time consent could complete in a browser;
                //   - the identity-proofing confirm button (verify-contact);
                //   - the self-hosted LoginController forms.
                // This went unnoticed from 2026-09-10, when the edge stopped
                // overwriting the header (infrastructure 0e52fa0), because V54's
                // standing consent grants let existing users skip the form.
                // Found by the intelli-accounting session on 2026-09-21. curl
                // sends no Origin at all, which is why no test here saw it.
                .headers(headers -> headers
                        .referrerPolicy(referrer -> referrer.policy(
                                org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter
                                        .ReferrerPolicy.SAME_ORIGIN))
                        .addHeaderWriter(new ContentSecurityPolicy()))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))

                .addFilterBefore(tenantResolverFilter, UsernamePasswordAuthenticationFilter.class)
                .addFilterAfter(appAuthorizationFilter, TenantResolverFilter.class)
                .addFilterAfter(jwtAuthenticationFilter, AppAuthorizationFilter.class)
                // SCIM has its own bearer-token scheme; the filter only
                // fires on /scim/v2/** paths and authenticates against the
                // app_clients table. Sits inside the chain so MDC enrichment
                // sees the populated tenant context.
                .addFilterAfter(scimAuthenticationFilter, JwtAuthenticationFilter.class)
                // Cross-tenant admin selector — honours X-WF-Tenant on
                // /api/admin/** once the caller's identity + home tenant are
                // resolved by the auth filters above.
                .addFilterAfter(crossTenantSelectorFilter, ScimAuthenticationFilter.class)
                // /api/admin/** needs an admin role in the acting tenant, not
                // merely a signed-in caller. After the selector so it judges
                // the tenant the call acts in.
                .addFilterAfter(adminAreaGateFilter, CrossTenantSelectorFilter.class)
                // Runs after auth + cross-tenant resolution so MDC carries the
                // effective actor + tenant + role on every downstream log line.
                .addFilterAfter(mdcEnrichmentFilter, CrossTenantSelectorFilter.class)

                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(
                                "/",
                                "/login/**",
                                "/oauth2/**",
                                "/saml2/**",
                                "/error",
                                "/webjars/**",
                                "/api/auth/**",
                                "/api/auth/mfa/verify",
                                "/api/auth/mfa/webauthn/assertion/**",
                                "/t/*/.well-known/openid-configuration",
                                // The same document at the two URLs an OAuth
                                // client builds first from a path-bearing
                                // issuer (RFC 8414 3.1 and its 5 compatibility
                                // notes). Public for the same reason as the
                                // appended form: a relying party reads
                                // discovery before it holds any credential.
                                "/.well-known/openid-configuration/t/*",
                                "/.well-known/oauth-authorization-server/t/*",
                                "/t/*/oauth2/jwks",
                                "/t/*/oauth2/token",
                                "/t/*/oauth2/userinfo",
                                "/t/*/oauth2/introspect",
                                "/t/*/oauth2/revoke",
                                "/t/*/oauth2/logout",
                                // /authorize is reachable both authenticated
                                // (renders consent) and unauthenticated (302
                                // to login). Permit so the controller's own
                                // state machine decides.
                                "/t/*/oauth2/authorize",
                                "/t/*/oauth2/authorize/decide",
                                // SAML IdP metadata — public like OIDC discovery
                                "/t/*/oauth2/register",
                                // RFC 7592 client configuration (CONF-4.3).
                                // Authenticated by the registration access
                                // token the client was issued, checked in the
                                // controller -- the Spring chain has no notion
                                // of that credential, so it passes through.
                                "/t/*/oauth2/register/*",
                                "/t/*/saml2/idp/metadata",
                                // PKI public endpoints — CRL, CA cert, OCSP responder (PRD X50-02/05)
                                "/t/*/pki/ca.pem",
                                "/t/*/pki/crl.pem",
                                "/t/*/pki/ocsp",
                                // SCIM endpoints — authenticated by their own filter
                                // (Bearer token against app_clients), so the Spring
                                // Security chain just passes them through.
                                "/scim/v2/**",
                                // Lightweight liveness probe for public
                                // monitors (the actuator endpoints below
                                // stay internal-only behind the GKE
                                // ingress, which only proxies /api/**,
                                // /saml2/**, /t/**, /scim/**, and /health).
                                "/health",
                                "/actuator/health/**",
                                "/actuator/prometheus",
                                "/actuator/circuitbreakers",
                                // OpenAPI / Swagger UI
                                "/v3/api-docs/**",
                                "/swagger-ui/**",
                                "/swagger-ui.html",
                                // Public order funnel from www.weldforge.org;
                                // creates a pending_orders row + redirects to
                                // Stripe. No app-authorisation header because
                                // the caller is a browser.
                                "/api/public/orders/**",
                                // Self-service trial sign-up: anonymous, browser/agent
                                // facing, provisions a live tenant immediately. Rate
                                // limited per IP by RateLimitingFilter.
                                "/api/public/signup", "/api/public/signup/**",
                                // Payment gateway webhooks — authenticated by
                                // their own signature header (Stripe-Signature,
                                // Paddle-Signature, etc.) verified per-gateway
                                // against the stored webhook secret.
                                "/api/webhooks/**"
                        ).permitAll()
                        .requestMatchers("/api/admin/**").authenticated()
                        .requestMatchers("/api/**").authenticated()
                        .anyRequest().authenticated()
                )

                // OAuth2 / social login — dynamic, per-tenant registrations.
                // The success handler is NOT optional here. Spring's default
                // saves the authentication into an HTTP session, and this
                // deployment is STATELESS (above), so without it a social
                // sign-in completed at the provider and left the person
                // anonymous to WeldForge -- a sign-in the product advertised
                // and that could not finish.
                .oauth2Login(oauth2 -> oauth2
                        .clientRegistrationRepository(clientRegistrationRepository)
                        // Asking for a provider a tenant has not configured is
                        // a 404, not a 500 -- see the resolver. The path is
                        // public, so anyone can ask for a combination that
                        // does not exist.
                        .authorizationEndpoint(ae -> ae.authorizationRequestResolver(
                                new tech.cwvermaak.weldforge.config.oauth.UnknownRegistrationTolerantResolver(
                                        clientRegistrationRepository,
                                        org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter
                                                .DEFAULT_AUTHORIZATION_REQUEST_BASE_URI)))
                        // BOTH services. Spring routes a sign-in whose scope
                        // includes openid (Google, Microsoft, Apple, LinkedIn)
                        // to oidcUserService and never consults userService;
                        // with only the latter set, those providers skipped
                        // every provisioning check (security review 2026-11-15).
                        .userInfoEndpoint(userInfo -> userInfo
                                .userService(customOAuth2UserService)
                                .oidcUserService(customOidcUserService))
                        .successHandler(oAuth2LoginSuccessHandler)
                        // WF-47: auto-mark a provider broken when the upstream
                        // rejects the tenant's client credentials in a live
                        // sign-in. Preserves the default redirect for every case.
                        .failureHandler(oAuth2LoginFailureHandler)
                )

                // SAML 2.0 Service Provider — dynamic, per-tenant upstream IdPs.
                //   SP-initiated login:   /saml2/authenticate/{slug}-saml-{key}
                //   Assertion consumer:   /login/saml2/sso/{slug}-saml-{key}
                //   SP metadata endpoint: /saml2/service-provider-metadata/{slug}-saml-{key}
                .saml2Login(saml2 -> saml2
                        .relyingPartyRegistrationRepository(relyingPartyRegistrationRepository)
                        .successHandler(samlSuccessHandler)
                )
                .saml2Metadata(org.springframework.security.config.Customizer.withDefaults())

                .logout(logout -> logout
                        .logoutSuccessUrl("/")
                        .permitAll()
                )

                // /api/** is consumed by the admin SPA's HttpClient, not by
                // a browser navigation, so an unauthenticated call should
                // return JSON 401 instead of the default 302 → /login that
                // oauth2Login() / saml2Login() install. Without this the SPA
                // follows the redirect, lands on /login, gets the
                // index.html SPA shell back (nginx try_files fallback) and
                // raises "Http failure during parsing" — the surface bug
                // the Service Accounts list query was hitting.
                .exceptionHandling(ex -> ex
                        .defaultAuthenticationEntryPointFor(
                                apiAuthenticationEntryPoint,
                                PathPatternRequestMatcher.withDefaults().matcher("/api/**"))
                );

        return http.build();
    }
}
