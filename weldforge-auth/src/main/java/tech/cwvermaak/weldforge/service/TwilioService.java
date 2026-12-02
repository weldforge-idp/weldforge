package tech.cwvermaak.weldforge.service;

import com.twilio.http.TwilioRestClient;
import com.twilio.rest.api.v2010.account.Message;
import com.twilio.type.PhoneNumber;
import io.github.resilience4j.circuitbreaker.CallNotPermittedException;
import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import io.github.resilience4j.circuitbreaker.CircuitBreakerRegistry;
import jakarta.persistence.EntityNotFoundException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import tech.cwvermaak.weldforge.model.Tenant;
import tech.cwvermaak.weldforge.model.TenantTwilioProvider;
import tech.cwvermaak.weldforge.repository.TenantTwilioProviderRepository;
import tech.cwvermaak.weldforge.service.resilience.PlatformSmsQuotaExceededException;
import tech.cwvermaak.weldforge.service.resilience.ProviderUnavailableException;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Tenant-aware SMS/WhatsApp dispatcher via Twilio. Credentials are loaded at
 * call time rather than from global env vars.
 *
 * <p>For SMS the sender is resolved in a fixed order (WF-39 / P3): the tenant's
 * own enabled {@link TenantTwilioProvider} always wins; only when the tenant has
 * none does an opted-in platform (operator-owned) account apply, subject to the
 * tenant's monthly quota. A tenant that has not opted in behaves exactly as
 * before. WhatsApp stays tenant-own only.
 *
 * <p>The Twilio Java SDK exposes a process-wide static {@code Twilio.init()}
 * which is incompatible with multi-tenant credentials. We bypass it by
 * constructing a {@link TwilioRestClient} per account and caching them so a
 * credential rotation invalidates the cache entry automatically.
 */
@Service
@Slf4j
public class TwilioService {

    private static final String CB_NAME = "twilio";

    private final TenantTwilioProviderRepository repository;
    private final PlatformSmsService platformSmsService;
    private final CircuitBreaker circuitBreaker;

    private final Map<String, TwilioRestClient> clientCache = new ConcurrentHashMap<>();

    public TwilioService(TenantTwilioProviderRepository repository,
                         PlatformSmsService platformSmsService,
                         CircuitBreakerRegistry registry) {
        this.repository = repository;
        this.platformSmsService = platformSmsService;
        this.circuitBreaker = registry.circuitBreaker(CB_NAME);
    }

    /**
     * Send an SMS to {@code to}, resolving the sender per WF-39: tenant's own
     * enabled config first, else an opted-in platform account within quota.
     *
     * @throws EntityNotFoundException        if the tenant has neither
     * @throws PlatformSmsQuotaExceededException if the platform monthly cap is spent
     */
    public void sendSms(Tenant tenant, String to, String messageBody) {
        SmsSource src = resolveSmsSource(tenant).orElseThrow(() ->
                new EntityNotFoundException("No enabled Twilio config for tenant " + tenant.getSlug()));

        if (!src.platform()) {
            sendVia("SMS", tenant, to, messageBody, false,
                    src.accountSid(), src.authToken(), src.fromPhone(), src.cacheKey());
            return;
        }

        // Platform-scope send (WF-39): claim one slot against the monthly cap
        // first, and give it back if the send itself fails.
        if (!platformSmsService.claimQuota(tenant.getId(), src.quota())) {
            throw new PlatformSmsQuotaExceededException(
                    "Monthly platform SMS limit reached for tenant " + tenant.getSlug());
        }
        try {
            sendVia("SMS", tenant, to, messageBody, true,
                    src.accountSid(), src.authToken(), src.fromPhone(), src.cacheKey());
            platformSmsService.meterSent(tenant.getSlug());
        } catch (RuntimeException e) {
            platformSmsService.releaseQuota(tenant.getId());
            throw e;
        }
    }

    /**
     * Decide which account an SMS for {@code tenant} should use, as data and
     * with no side effects (the quota is claimed later, by the caller). The
     * tenant's own enabled config always wins; only when it has none is an
     * opted-in platform account consulted. Package-visible for unit testing the
     * ordering without touching the Twilio SDK.
     */
    Optional<SmsSource> resolveSmsSource(Tenant tenant) {
        if (tenant == null) {
            throw new IllegalStateException("Cannot send SMS without a tenant");
        }
        Optional<TenantTwilioProvider> own = repository.findByTenantIdAndEnabledTrue(tenant.getId());
        if (own.isPresent()) {
            TenantTwilioProvider cfg = own.get();
            return Optional.of(new SmsSource(cfg.getAccountSid(), cfg.getAuthToken(), cfg.getFromPhone(),
                    tenant.getId() + ":" + cfg.getAccountSid(), false, null));
        }
        return platformSmsService.resolvePlatform(tenant.getId())
                .map(p -> new SmsSource(p.accountSid(), p.authToken(), p.fromPhone(),
                        "platform:" + p.accountSid(), true, p.effectiveMonthlyQuota()));
    }

    /** A resolved SMS sender: credentials, cache key, and whether platform-scoped. */
    record SmsSource(String accountSid, String authToken, String fromPhone,
                     String cacheKey, boolean platform, Integer quota) {}

    /**
     * Send a WhatsApp message using the calling tenant's own Twilio config.
     * Requires the tenant's caller-id number to be WhatsApp-enabled in Twilio.
     * Platform scope does not apply to WhatsApp.
     */
    public void sendWhatsApp(Tenant tenant, String to, String messageBody) {
        TenantTwilioProvider config = requireEnabledOwnConfig(tenant);
        sendVia("WhatsApp", tenant, "whatsapp:" + to, messageBody, false,
                config.getAccountSid(), config.getAuthToken(), "whatsapp:" + config.getFromPhone(),
                tenant.getId() + ":" + config.getAccountSid());
    }

    /** Evict cached clients for a tenant — call after credential rotation. */
    public void invalidateCache(Long tenantId) {
        clientCache.keySet().removeIf(k -> k.startsWith(tenantId + ":"));
    }

    /** Evict the cached client for a platform account — call after it is rotated. */
    public void invalidatePlatformCache(String accountSid) {
        clientCache.remove("platform:" + accountSid);
    }

    // ---- Internals --------------------------------------------------

    private void sendVia(String channel, Tenant tenant, String to, String body, boolean platform,
                         String accountSid, String authToken, String from, String cacheKey) {
        TwilioRestClient client = clientFor(cacheKey, accountSid, authToken);
        runInCircuitBreaker(channel, tenant, platform, () ->
                Message.creator(new PhoneNumber(to), new PhoneNumber(from), body).create(client));
    }

    private void runInCircuitBreaker(String channel, Tenant tenant, boolean platform, Runnable call) {
        try {
            circuitBreaker.executeRunnable(call);
        } catch (CallNotPermittedException cbOpen) {
            log.warn("Twilio CB open — rejecting {} for tenant {}", channel, tenant.getSlug());
            throw new ProviderUnavailableException(CB_NAME,
                    "Twilio " + channel + " is temporarily unavailable, please retry shortly");
        } catch (Exception e) {
            log.error("Twilio {} ({}) send failed for tenant {}: {}", channel,
                    platform ? "platform" : "tenant", tenant.getSlug(), e.getMessage());
            throw new IllegalStateException("Failed to send " + channel + " via Twilio: " + e.getMessage(), e);
        }
    }

    private TenantTwilioProvider requireEnabledOwnConfig(Tenant tenant) {
        if (tenant == null) {
            throw new IllegalStateException("Cannot send without a tenant");
        }
        return repository.findByTenantIdAndEnabledTrue(tenant.getId())
                .orElseThrow(() -> new EntityNotFoundException(
                        "No enabled Twilio config for tenant " + tenant.getSlug()));
    }

    private TwilioRestClient clientFor(String key, String accountSid, String authToken) {
        return clientCache.computeIfAbsent(key, k ->
                new TwilioRestClient.Builder(accountSid, authToken).build());
    }
}
