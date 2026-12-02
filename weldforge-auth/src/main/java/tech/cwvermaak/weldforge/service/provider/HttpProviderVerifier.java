package tech.cwvermaak.weldforge.service.provider;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import tech.cwvermaak.weldforge.config.oauth.DatabaseClientRegistrationRepository;
import tech.cwvermaak.weldforge.model.TenantSocialProvider;
import tech.cwvermaak.weldforge.service.security.EgressGuard;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

/**
 * The production {@link ProviderVerifier}: reaches the provider's OIDC issuer
 * (or authorization endpoint) through the {@link EgressGuard}, with a short
 * timeout, and reports whether it responded. It does not prove the client
 * secret is valid — that is only checkable in a real authorization-code flow —
 * so a green result means "configured and reachable", and a red one is a dead
 * endpoint, a DNS/TLS fault or a wholesale misconfiguration.
 */
@Component
public class HttpProviderVerifier implements ProviderVerifier {

    private static final Logger log = LoggerFactory.getLogger(HttpProviderVerifier.class);

    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NORMAL)
            .build();

    @Override
    public Outcome verify(TenantSocialProvider provider) {
        String probe = DatabaseClientRegistrationRepository.verifyProbeUri(provider.getProvider());
        final URI uri;
        try {
            uri = EgressGuard.validate(probe); // SSRF guard, even for our own baked URLs
        } catch (Exception e) {
            return Outcome.refused("Provider endpoint not allowed: " + probe);
        }
        try {
            HttpRequest req = HttpRequest.newBuilder(uri)
                    .timeout(Duration.ofSeconds(8))
                    .GET()
                    .build();
            HttpResponse<Void> resp = http.send(req, HttpResponse.BodyHandlers.discarding());
            int code = resp.statusCode();
            // Any HTTP answer (including 401/403/405 from an endpoint that will
            // not talk to an unauthenticated probe) proves the endpoint is live
            // and reachable, which is all this check can honestly assert. A 5xx
            // is the provider itself being unwell.
            if (code >= 500) {
                return Outcome.refused("Provider returned HTTP " + code + " at " + uri.getHost());
            }
            return Outcome.reached("Reached " + uri.getHost() + " (HTTP " + code + ")");
        } catch (Exception e) {
            log.debug("Provider verify failed for {}: {}", provider.getProvider(), e.toString());
            return Outcome.refused("Could not reach " + uri.getHost() + ": " + e.getClass().getSimpleName());
        }
    }
}
