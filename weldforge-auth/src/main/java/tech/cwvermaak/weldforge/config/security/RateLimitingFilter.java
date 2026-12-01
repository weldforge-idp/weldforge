package tech.cwvermaak.weldforge.config.security;

import io.github.bucket4j.ConsumptionProbe;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import tech.cwvermaak.weldforge.service.security.RateLimitingService;
import tech.cwvermaak.weldforge.service.security.RateLimitingService.Bucket4jEndpoint;

import java.io.IOException;
import java.util.Map;

/**
 * Applies rate limits to the sensitive auth endpoints. Buckets are keyed by
 * the caller's IP as resolved by Tomcat's {@code RemoteIpValve}, so an
 * attacker running a credential stuffing run from one host hits the cap
 * quickly without affecting other traffic.
 *
 * <p>The key is only meaningful while
 * {@code server.tomcat.remoteip.internal-proxies} names a narrow trust
 * boundary (B-AUTH-1). Widen it to {@code .*} and the valve walks the whole
 * {@code X-Forwarded-For} chain and hands back the leftmost entry, which a
 * client sets freely — a fresh bucket per request, and no rate limit at all.
 *
 * <p>Buckets are in-memory and therefore per-instance. That is sound at
 * {@code replicas: 1} (which {@code apps/weldforge/base/api-deployment.yaml}
 * pins deliberately) and must move to the shared bucket4j store BEFORE
 * replicas are raised, not after — N replicas otherwise means N times the
 * configured limit.
 *
 * Rejections return HTTP 429 with {@code Retry-After} so clients can back
 * off politely.
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class RateLimitingFilter extends OncePerRequestFilter {

    // Map.ofEntries, not Map.of: Map.of is limited to 10 key/value pairs and
    // this list reached exactly 10 at F61, so the next route added would have
    // failed to compile with an error naming an argument count rather than a
    // limit. The cliff is removed here rather than left for whoever walks off it.
    private static final Map<String, Bucket4jEndpoint> ROUTES = Map.ofEntries(
            Map.entry("/api/auth/login",               Bucket4jEndpoint.LOGIN),
            Map.entry("/api/auth/register",            Bucket4jEndpoint.REGISTER),
            // Self-service trial sign-up creates a whole tenant; limit it at
            // least as tightly as a user registration, per IP.
            Map.entry("/api/public/signup",            Bucket4jEndpoint.REGISTER),
            Map.entry("/api/auth/mfa/verify",          Bucket4jEndpoint.MFA_VERIFY),
            // B-AUTH-3: throttle account-recovery + SMS-send (email-abuse /
            // SendGrid-quota exhaustion / SMS toll-fraud).
            Map.entry("/api/auth/forgot-password",     Bucket4jEndpoint.RECOVERY),
            Map.entry("/api/auth/reset-password",      Bucket4jEndpoint.RECOVERY),
            Map.entry("/api/auth/resend-verification", Bucket4jEndpoint.RECOVERY),
            Map.entry("/api/auth/mfa/sms/send",        Bucket4jEndpoint.RECOVERY),
            // B-AUTH-5 (F60): /mfa/reset re-verifies the password, so left
            // unthrottled it answered password guesses at full speed. Same
            // bucket as the other rare, sensitive operations; LOGIN would have
            // let a reset attempt and a sign-in starve each other behind one
            // office NAT. The per-user lockout in MfaService.selfReset is the
            // control that survives an attacker rotating source addresses.
            Map.entry("/api/auth/mfa/reset",           Bucket4jEndpoint.RECOVERY),
            // B-AUTH-6 (F61): the last endpoint that re-verifies the account
            // password. Its OWN bucket rather than RECOVERY, because a
            // successful change consumes a token too and RECOVERY's 5/hour
            // would throttle an office rotating passwords after an incident.
            // See RateLimitingService.passwordChangeBuckets.
            Map.entry("/api/auth/change-password",     Bucket4jEndpoint.PASSWORD_CHANGE),
            // Anonymous: one pending order + one gateway checkout per call.
            Map.entry("/api/public/orders",            Bucket4jEndpoint.PUBLIC_ORDER)
    );

    private final RateLimitingService rateLimitingService;

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        Bucket4jEndpoint endpoint = ROUTES.get(matchPath(request));
        if (endpoint == null) {
            chain.doFilter(request, response);
            return;
        }

        String key = clientIp(request);
        ConsumptionProbe probe = rateLimitingService.tryConsume(endpoint, key);

        if (!probe.isConsumed()) {
            long retryAfterSeconds = Math.max(1, probe.getNanosToWaitForRefill() / 1_000_000_000L);
            log.warn("Rate limit exceeded endpoint={} ip={} retry_after_s={}",
                    endpoint, key, retryAfterSeconds);
            response.setHeader("Retry-After", String.valueOf(retryAfterSeconds));
            // RFC 9457 (CONF-7.3), keeping retryAfterSeconds as an extension.
            java.util.Map<String, Object> problem = tech.cwvermaak.weldforge.config.ApiProblem.body(
                    org.springframework.http.HttpStatus.TOO_MANY_REQUESTS, "too_many_requests",
                    "Too many requests; retry after " + retryAfterSeconds + " seconds", request);
            problem.put("retryAfterSeconds", retryAfterSeconds);
            tech.cwvermaak.weldforge.config.ApiProblem.write(response, problem);
            return;
        }

        response.setHeader("X-RateLimit-Remaining", String.valueOf(probe.getRemainingTokens()));
        chain.doFilter(request, response);
    }

    /**
     * The path to match against {@link #ROUTES}, decoded and normalised so it
     * cannot be dodged by encoding (WF-14).
     *
     * <p>{@code getRequestURI()} is the raw, percent-encoded request target per
     * the servlet spec, but Tomcat decodes and normalises before it routes to a
     * controller — so {@code /api/auth/lo%67in}, a trailing slash, or matrix
     * parameters would all reach the login handler while missing a lookup keyed
     * on the raw URI, leaving the endpoint unthrottled. The container's own
     * {@code getServletPath()}/{@code getPathInfo()} are the decoded, normalised
     * path it matched the handler with, so keying on them matches exactly what
     * ran. A single trailing slash and any matrix parameters are trimmed so
     * {@code /api/auth/login/} and {@code /api/auth/login;x=1} map to the same
     * bucket. The {@code getRequestURI()} fallback (for an unusual servlet
     * mapping that leaves the servlet path empty) is decoded through
     * {@link java.net.URI} so it cannot carry the encoding past the guard.
     */
    static String matchPath(HttpServletRequest request) {
        String servletPath = request.getServletPath();
        String pathInfo = request.getPathInfo();
        String path = (servletPath == null ? "" : servletPath) + (pathInfo == null ? "" : pathInfo);
        if (path.isEmpty()) {
            try {
                String decoded = new java.net.URI(request.getRequestURI()).getPath();
                if (decoded != null) path = decoded;
            } catch (java.net.URISyntaxException ignored) {
                path = request.getRequestURI() == null ? "" : request.getRequestURI();
            }
        }
        int semicolon = path.indexOf(';');
        if (semicolon >= 0) path = path.substring(0, semicolon);
        while (path.length() > 1 && path.endsWith("/")) {
            path = path.substring(0, path.length() - 1);
        }
        return path;
    }

    private static String clientIp(HttpServletRequest request) {
        // B-AUTH-1: trust ONLY the address resolved by Tomcat's RemoteIpValve
        // (server.forward-headers-strategy=native), which walks X-Forwarded-For
        // right-to-left skipping trusted internal proxies and lands on the real
        // client. Parsing the raw header here and taking the LEFTMOST token
        // trusted an attacker-supplied value — a spoofed `X-Forwarded-For:
        // <random>` minted a fresh per-IP bucket on every request, defeating the
        // rate limiter.
        //
        // getRemoteAddr() is NOT inherently unspoofable, which an earlier
        // version of this comment claimed. It returns whatever the valve put
        // there, and the valve's answer depends entirely on
        // server.tomcat.remoteip.internal-proxies. That property was `.*`, so
        // every chain entry counted as a trusted proxy, the walk consumed the
        // lot, and the valve returned the leftmost entry: this call and the
        // raw header's leftmost token were the same value, and this fix fixed
        // nothing. The boundary is now narrow. Read that property's comment
        // before trusting this one.
        return request.getRemoteAddr();
    }
}
